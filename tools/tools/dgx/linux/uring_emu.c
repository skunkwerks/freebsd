/*
 * uring_emu.c - userspace stand-in for the part of liburing that the b12x
 * checkpoint loader and PLE row reader use (vLLM, flashinfer.experimental.b12x).
 *
 * FreeBSD's Linuxulator has no io_uring_setup(2).  This library is preloaded
 * (LD_PRELOAD) into the Linux process and replaces liburing's exported entry
 * points.  The ring memory that liburing's inline helpers touch
 * (io_uring_get_sqe, io_uring_cqe_seen, io_uring_for_each_cqe, ...) is ordinary
 * heap memory laid out the way the kernel would lay it out; submitted reads are
 * done with pread(2) by a small pool of threads, completions are posted to the
 * completion ring.
 *
 * Supported opcodes: IORING_OP_READ_FIXED, IORING_OP_READ, IORING_OP_NOP.
 * Anything else completes with -EINVAL.  Setup flags other than 0 are refused.
 *
 * Build inside the Linux root, against its own liburing.h (2.5 here):
 *   cc -O2 -fPIC -shared -pthread -o uring_emu.so uring_emu.c
 * Knobs: URING_EMU_THREADS (default 16, per ring), URING_EMU_DEBUG=1.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <liburing.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct emu {
	pthread_mutex_t	mtx;
	pthread_cond_t	work;		/* jobs queued */
	pthread_cond_t	done;		/* a completion was posted */
	unsigned	sq_head, sq_tail, sq_flags, sq_dropped;
	unsigned	cq_head, cq_tail, cq_flags, cq_overflow;
	unsigned	sq_entries, cq_entries;
	unsigned	*sq_array;
	struct io_uring_sqe *sqes;
	struct io_uring_cqe *cqes;
	struct io_uring_sqe *jobs;	/* FIFO of submitted sqes, cq_entries long */
	unsigned	job_head, job_count;
	unsigned	running;	/* jobs taken by a worker, not yet posted */
	int		*files;
	unsigned	nfiles;
	pthread_t	*threads;
	unsigned	nthreads;
	int		stop;
};

static int emu_debug = -1;

static void
dbg(const char *fmt, ...)
{
	va_list ap;

	if (emu_debug < 0)
		emu_debug = getenv("URING_EMU_DEBUG") != NULL;
	if (!emu_debug)
		return;
	va_start(ap, fmt);
	fputs("uring_emu: ", stderr);
	vfprintf(stderr, fmt, ap);
	fputc('\n', stderr);
	va_end(ap);
}

static struct emu *
emu_of(struct io_uring *ring)
{
	return (ring->sq.ring_ptr);
}

static int
emu_do(struct emu *e, const struct io_uring_sqe *sqe)
{
	int fd = sqe->fd;
	ssize_t n;

	if (sqe->opcode == IORING_OP_NOP)
		return (0);
	if (sqe->opcode != IORING_OP_READ_FIXED && sqe->opcode != IORING_OP_READ)
		return (-EINVAL);
	if (sqe->flags & IOSQE_FIXED_FILE) {
		/* the file table only changes with no I/O outstanding */
		if (fd < 0 || (unsigned)fd >= e->nfiles || e->files[fd] < 0)
			return (-EBADF);
		fd = e->files[fd];
	}
	do {
		n = pread(fd, (void *)(uintptr_t)sqe->addr, sqe->len, (off_t)sqe->off);
	} while (n < 0 && errno == EINTR);
	return (n < 0 ? -errno : (int)n);
}

/* Called with the mutex held; may drop it while the completion ring is full. */
static void
emu_post(struct emu *e, __u64 user_data, int res)
{
	struct io_uring_cqe *cqe;
	unsigned tail;

	for (;;) {
		tail = e->cq_tail;
		if (tail - __atomic_load_n(&e->cq_head, __ATOMIC_ACQUIRE) < e->cq_entries)
			break;
		/* the reader advances cq_head without telling us: poll */
		pthread_mutex_unlock(&e->mtx);
		usleep(200);
		pthread_mutex_lock(&e->mtx);
	}
	cqe = &e->cqes[tail & (e->cq_entries - 1)];
	cqe->user_data = user_data;
	cqe->res = res;
	cqe->flags = 0;
	__atomic_store_n(&e->cq_tail, tail + 1, __ATOMIC_RELEASE);
	pthread_cond_broadcast(&e->done);
}

static void *
emu_worker(void *arg)
{
	struct emu *e = arg;
	struct io_uring_sqe sqe;
	int res;

	pthread_mutex_lock(&e->mtx);
	for (;;) {
		while (e->job_count == 0 && !e->stop)
			pthread_cond_wait(&e->work, &e->mtx);
		if (e->job_count == 0)
			break;
		sqe = e->jobs[e->job_head];
		e->job_head = (e->job_head + 1) % e->cq_entries;
		e->job_count--;
		e->running++;
		pthread_mutex_unlock(&e->mtx);
		res = emu_do(e, &sqe);
		pthread_mutex_lock(&e->mtx);
		emu_post(e, sqe.user_data, res);
		e->running--;
	}
	pthread_mutex_unlock(&e->mtx);
	return (NULL);
}

static void
emu_free(struct emu *e)
{
	unsigned i;

	if (e == NULL)
		return;
	for (i = 0; i < e->nfiles; i++)
		if (e->files[i] >= 0)
			close(e->files[i]);
	free(e->files);
	free(e->threads);
	free(e->sq_array);
	free(e->sqes);
	free(e->cqes);
	free(e->jobs);
	pthread_mutex_destroy(&e->mtx);
	pthread_cond_destroy(&e->work);
	pthread_cond_destroy(&e->done);
	free(e);
}

int
io_uring_queue_init_params(unsigned entries, struct io_uring *ring,
    struct io_uring_params *p)
{
	struct emu *e;
	const char *s;
	unsigned i, n;

	if (entries == 0 || entries > 32768)
		return (-EINVAL);
	if (p != NULL && p->flags != 0)
		return (-EINVAL);
	for (n = 1; n < entries; n <<= 1)
		;
	e = calloc(1, sizeof(*e));
	if (e == NULL)
		return (-ENOMEM);
	pthread_mutex_init(&e->mtx, NULL);
	pthread_cond_init(&e->work, NULL);
	pthread_cond_init(&e->done, NULL);
	e->sq_entries = n;
	e->cq_entries = 2 * n;
	e->sq_array = calloc(n, sizeof(*e->sq_array));
	e->sqes = calloc(n, sizeof(*e->sqes));
	e->cqes = calloc(e->cq_entries, sizeof(*e->cqes));
	e->jobs = calloc(e->cq_entries, sizeof(*e->jobs));
	e->nthreads = 16;
	if ((s = getenv("URING_EMU_THREADS")) != NULL && atoi(s) > 0)
		e->nthreads = atoi(s);
	if (e->nthreads > n)
		e->nthreads = n;
	e->threads = calloc(e->nthreads, sizeof(*e->threads));
	if (!e->sq_array || !e->sqes || !e->cqes || !e->jobs || !e->threads) {
		emu_free(e);
		return (-ENOMEM);
	}
	for (i = 0; i < n; i++)
		e->sq_array[i] = i;
	for (i = 0; i < e->nthreads; i++) {
		int error = pthread_create(&e->threads[i], NULL, emu_worker, e);

		if (error != 0) {
			pthread_mutex_lock(&e->mtx);
			e->stop = 1;
			pthread_cond_broadcast(&e->work);
			pthread_mutex_unlock(&e->mtx);
			while (i-- > 0)
				pthread_join(e->threads[i], NULL);
			emu_free(e);
			return (-error);
		}
	}

	memset(ring, 0, sizeof(*ring));
	ring->sq.khead = &e->sq_head;
	ring->sq.ktail = &e->sq_tail;
	ring->sq.kring_mask = &ring->sq.ring_mask;
	ring->sq.kring_entries = &ring->sq.ring_entries;
	ring->sq.kflags = &e->sq_flags;
	ring->sq.kdropped = &e->sq_dropped;
	ring->sq.array = e->sq_array;
	ring->sq.sqes = e->sqes;
	ring->sq.ring_mask = n - 1;
	ring->sq.ring_entries = n;
	ring->sq.ring_ptr = e;
	ring->cq.khead = &e->cq_head;
	ring->cq.ktail = &e->cq_tail;
	ring->cq.kring_mask = &ring->cq.ring_mask;
	ring->cq.kring_entries = &ring->cq.ring_entries;
	ring->cq.kflags = &e->cq_flags;
	ring->cq.koverflow = &e->cq_overflow;
	ring->cq.cqes = e->cqes;
	ring->cq.ring_mask = e->cq_entries - 1;
	ring->cq.ring_entries = e->cq_entries;
	ring->ring_fd = ring->enter_ring_fd = -1;
	if (p != NULL) {
		p->sq_entries = n;
		p->cq_entries = e->cq_entries;
		p->features = 0;
	}
	dbg("ring %p: %u entries, %u threads", (void *)ring, n, e->nthreads);
	return (0);
}

int
io_uring_queue_init(unsigned entries, struct io_uring *ring, unsigned flags)
{
	struct io_uring_params p;

	memset(&p, 0, sizeof(p));
	p.flags = flags;
	return (io_uring_queue_init_params(entries, ring, &p));
}

void
io_uring_queue_exit(struct io_uring *ring)
{
	struct emu *e = emu_of(ring);
	unsigned i;

	if (e == NULL)
		return;
	pthread_mutex_lock(&e->mtx);
	e->stop = 1;		/* workers finish what is queued, then leave */
	pthread_cond_broadcast(&e->work);
	pthread_mutex_unlock(&e->mtx);
	for (i = 0; i < e->nthreads; i++)
		pthread_join(e->threads[i], NULL);
	ring->sq.ring_ptr = NULL;
	emu_free(e);
	dbg("ring %p: closed", (void *)ring);
}

int
io_uring_register_buffers(struct io_uring *ring, const struct iovec *iovecs,
    unsigned nr_iovecs)
{
	(void)ring; (void)iovecs; (void)nr_iovecs;
	return (0);		/* READ_FIXED carries the address itself */
}

int
io_uring_unregister_buffers(struct io_uring *ring)
{
	(void)ring;
	return (0);
}

int
io_uring_register_files(struct io_uring *ring, const int *files, unsigned nr_files)
{
	struct emu *e = emu_of(ring);
	int *copy, error = 0;
	unsigned i;

	copy = calloc(nr_files ? nr_files : 1, sizeof(*copy));
	if (copy == NULL)
		return (-ENOMEM);
	for (i = 0; i < nr_files; i++) {
		/* the kernel holds its own reference; so do we */
		copy[i] = files[i] < 0 ? -1 : dup(files[i]);
		if (files[i] >= 0 && copy[i] < 0) {
			error = -errno;
			while (i-- > 0)
				if (copy[i] >= 0)
					close(copy[i]);
			free(copy);
			return (error);
		}
	}
	pthread_mutex_lock(&e->mtx);
	if (e->files != NULL)
		error = -EBUSY;
	else {
		e->files = copy;
		e->nfiles = nr_files;
	}
	pthread_mutex_unlock(&e->mtx);
	if (error != 0) {
		for (i = 0; i < nr_files; i++)
			if (copy[i] >= 0)
				close(copy[i]);
		free(copy);
	}
	return (error);
}

int
io_uring_unregister_files(struct io_uring *ring)
{
	struct emu *e = emu_of(ring);
	int *old;
	unsigned i, n;

	pthread_mutex_lock(&e->mtx);
	while (e->job_count != 0 || e->running != 0)
		pthread_cond_wait(&e->done, &e->mtx);
	old = e->files;
	n = e->nfiles;
	e->files = NULL;
	e->nfiles = 0;
	pthread_mutex_unlock(&e->mtx);
	if (old == NULL)
		return (-ENXIO);
	for (i = 0; i < n; i++)
		if (old[i] >= 0)
			close(old[i]);
	free(old);
	return (0);
}

int
io_uring_submit(struct io_uring *ring)
{
	struct emu *e = emu_of(ring);
	struct io_uring_sq *sq = &ring->sq;
	struct io_uring_sqe sqe;
	unsigned n = 0;

	pthread_mutex_lock(&e->mtx);
	while (sq->sqe_head != sq->sqe_tail) {
		sqe = sq->sqes[sq->sqe_head & sq->ring_mask];
		sq->sqe_head++;
		n++;
		if (e->job_count == e->cq_entries) {
			/* more outstanding than the completion ring holds: do it here */
			int res;

			pthread_mutex_unlock(&e->mtx);
			res = emu_do(e, &sqe);
			pthread_mutex_lock(&e->mtx);
			emu_post(e, sqe.user_data, res);
			continue;
		}
		e->jobs[(e->job_head + e->job_count) % e->cq_entries] = sqe;
		e->job_count++;
	}
	/* everything handed over is consumed at once, as far as get_sqe can tell */
	__atomic_store_n(&e->sq_tail, sq->sqe_tail, __ATOMIC_RELEASE);
	__atomic_store_n(&e->sq_head, sq->sqe_head, __ATOMIC_RELEASE);
	if (n != 0)
		pthread_cond_broadcast(&e->work);
	pthread_mutex_unlock(&e->mtx);
	return ((int)n);
}

int
__io_uring_get_cqe(struct io_uring *ring, struct io_uring_cqe **cqe_ptr,
    unsigned submit, unsigned wait_nr, sigset_t *sigmask)
{
	struct emu *e = emu_of(ring);
	unsigned head;

	(void)sigmask;
	if (submit != 0)
		io_uring_submit(ring);
	pthread_mutex_lock(&e->mtx);
	for (;;) {
		head = __atomic_load_n(&e->cq_head, __ATOMIC_ACQUIRE);
		if (e->cq_tail - head >= (wait_nr ? wait_nr : 1))
			break;
		if (wait_nr == 0) {
			pthread_mutex_unlock(&e->mtx);
			*cqe_ptr = NULL;
			return (-EAGAIN);
		}
		pthread_cond_wait(&e->done, &e->mtx);
	}
	*cqe_ptr = &e->cqes[head & (e->cq_entries - 1)];
	pthread_mutex_unlock(&e->mtx);
	return (0);
}

int
io_uring_submit_and_wait(struct io_uring *ring, unsigned wait_nr)
{
	struct io_uring_cqe *cqe;
	int n = io_uring_submit(ring);

	if (n >= 0 && wait_nr != 0)
		(void)__io_uring_get_cqe(ring, &cqe, 0, wait_nr, NULL);
	return (n);
}
