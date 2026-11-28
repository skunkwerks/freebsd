/*
 * uring_emu_test.c - read a file through liburing (READ_FIXED, registered files,
 * O_DIRECT, queue depth 64) and compare with plain pread.  Run it with and
 * without LD_PRELOAD=uring_emu.so:
 *   cc -O2 -o uring_emu_test uring_emu_test.c -luring
 *   uring_emu_test FILE [MiB]
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <liburing.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define DEPTH	64
#define BLK	(256 * 1024)

int
main(int argc, char **argv)
{
	struct io_uring ring;
	struct iovec iov[DEPTH];
	struct io_uring_cqe *cqe;
	struct timespec t0, t1;
	char *bufs, *ref;
	long long total, off = 0, done = 0, bad = 0;
	int fd, rfd, error, outstanding = 0, freeslot[DEPTH], nfree = DEPTH;
	long long slot_off[DEPTH];

	if (argc < 2)
		return (2);
	total = (argc > 2 ? atoll(argv[2]) : 256) * 1024 * 1024;
	fd = open(argv[1], O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_DIRECT);
	rfd = open(argv[1], O_RDONLY);
	if (fd < 0 || rfd < 0) { perror("open"); return (1); }
	printf("F_GETFL O_DIRECT: %s\n", (fcntl(fd, F_GETFL) & O_DIRECT) ? "set" : "NOT set");
	if (posix_memalign((void **)&bufs, 4096, (size_t)DEPTH * BLK) ||
	    posix_memalign((void **)&ref, 4096, BLK))
		return (1);
	error = io_uring_queue_init(DEPTH, &ring, 0);
	if (error < 0) { printf("io_uring_queue_init: %s\n", strerror(-error)); return (1); }
	for (int i = 0; i < DEPTH; i++) {
		iov[i].iov_base = bufs + (size_t)i * BLK;
		iov[i].iov_len = BLK;
		freeslot[i] = i;
	}
	if ((error = io_uring_register_buffers(&ring, iov, DEPTH)) < 0 ||
	    (error = io_uring_register_files(&ring, &fd, 1)) < 0) {
		printf("register: %s\n", strerror(-error));
		return (1);
	}
	clock_gettime(CLOCK_MONOTONIC, &t0);
	while (off < total || outstanding) {
		int queued = 0;

		while (nfree && off < total) {
			struct io_uring_sqe *sqe = io_uring_get_sqe(&ring);
			int s = freeslot[--nfree];

			io_uring_prep_read_fixed(sqe, 0, iov[s].iov_base, BLK, off, s);
			sqe->flags |= IOSQE_FIXED_FILE;
			io_uring_sqe_set_data64(sqe, s);
			slot_off[s] = off;
			off += BLK;
			queued++;
		}
		if (queued) {
			error = io_uring_submit(&ring);
			if (error != queued) { printf("submit: %d of %d\n", error, queued); return (1); }
			outstanding += queued;
		}
		if ((error = io_uring_wait_cqe(&ring, &cqe)) < 0) {
			printf("wait: %s\n", strerror(-error));
			return (1);
		}
		unsigned head, n = 0;
		io_uring_for_each_cqe(&ring, head, cqe) {
			int s = (int)io_uring_cqe_get_data64(cqe);

			n++;
			if (cqe->res < 0) { printf("read: %s\n", strerror(-cqe->res)); return (1); }
			if (cqe->res == 0) { total = 0; continue; }	/* end of file */
			if (pread(rfd, ref, cqe->res, slot_off[s]) != cqe->res ||
			    memcmp(ref, iov[s].iov_base, cqe->res) != 0)
				bad++;
			done += cqe->res;
			freeslot[nfree++] = s;
		}
		io_uring_cq_advance(&ring, n);
		outstanding -= n;
	}
	clock_gettime(CLOCK_MONOTONIC, &t1);
	io_uring_unregister_files(&ring);
	io_uring_queue_exit(&ring);
	printf("%lld bytes, %lld mismatching blocks, %.2f s (includes the compare reads)\n", done, bad,
	    (t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) / 1e9);
	return (bad != 0);
}
