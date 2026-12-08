/*
 * kmsprobe: minimal KMS test without libdrm.
 *
 *   kmsprobe [-d /dev/dri/card0]            list resources, connectors, modes (read-only)
 *   kmsprobe [-d dev] -s [-c connector_id] [-t seconds]
 *                                            colour bars on the first connected connector
 *                                            (dumb buffer + SETCRTC), hold, then restore
 *
 * Build: cc -O2 -Wall -I ~/src/nvidia-gb10-freebsd/work/drm-kmod/include/uapi -o kmsprobe kmsprobe.c
 */
#include <sys/param.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <drm/drm.h>
#include <drm/drm_mode.h>

static const char *conn_type[] = {
	"Unknown", "VGA", "DVI-I", "DVI-D", "DVI-A", "Composite", "SVIDEO", "LVDS",
	"Component", "DIN", "DP", "HDMI-A", "HDMI-B", "TV", "eDP", "Virtual", "DSI",
	"DPI", "Writeback", "SPI", "USB"
};
static const char *conn_state[] = { "?", "connected", "disconnected", "unknown" };

static int
xioctl(int fd, unsigned long req, void *arg, const char *name)
{
	int r;

	do {
		r = ioctl(fd, req, arg);
	} while (r == -1 && (errno == EINTR || errno == EAGAIN));
	if (r == -1)
		warn("%s", name);
	return (r);
}
#define	IOC(fd, req, arg)	xioctl(fd, req, arg, #req)

static void
fill_bars(uint32_t *p, uint32_t w, uint32_t h, uint32_t pitch)
{
	static const uint32_t bars[8] = {
		0xffffff, 0xffff00, 0x00ffff, 0x00ff00, 0xff00ff, 0xff0000, 0x0000ff, 0x000000
	};
	uint32_t x, y;

	for (y = 0; y < h; y++) {
		uint32_t *row = (uint32_t *)((uint8_t *)p + (size_t)y * pitch);
		for (x = 0; x < w; x++)
			row[x] = bars[(uint64_t)x * 8 / w];
	}
}

int
main(int argc, char **argv)
{
	const char *dev = "/dev/dri/card0";
	struct drm_version v;
	struct drm_mode_card_res res;
	struct drm_mode_get_connector conn;
	struct drm_mode_modeinfo *modes = NULL, usemode;
	struct drm_mode_get_encoder enc;
	struct drm_mode_crtc crtc, saved;
	struct drm_get_cap cap;
	uint32_t *crtcs, *conns, *encs, *cencs;
	uint32_t want_conn = 0, use_conn = 0, use_crtc = 0;
	char name[64], date[64], desc[128];
	int ch, fd, doset = 0, bufonly = 0, hold = 10, have_mode = 0;
	unsigned i, j;

	while ((ch = getopt(argc, argv, "d:sbc:t:")) != -1) {
		switch (ch) {
		case 'd': dev = optarg; break;
		case 's': doset = 1; break;
		case 'b': doset = bufonly = 1; break;	/* dumb buffer test, no modeset */
		case 'c': want_conn = strtoul(optarg, NULL, 0); break;
		case 't': hold = atoi(optarg); break;
		default:
			errx(2, "usage: kmsprobe [-d dev] [-s [-c connector] [-t seconds]]");
		}
	}

	fd = open(dev, O_RDWR | O_CLOEXEC);
	if (fd == -1)
		err(1, "open %s", dev);
	printf("opened %s\n", dev);
	fflush(stdout);

	memset(&v, 0, sizeof(v));
	v.name = name; v.name_len = sizeof(name) - 1;
	v.date = date; v.date_len = sizeof(date) - 1;
	v.desc = desc; v.desc_len = sizeof(desc) - 1;
	memset(name, 0, sizeof(name)); memset(date, 0, sizeof(date)); memset(desc, 0, sizeof(desc));
	if (IOC(fd, DRM_IOCTL_VERSION, &v) == 0)
		printf("driver %s %d.%d.%d date %s desc %s\n", name, v.version_major,
		    v.version_minor, v.version_patchlevel, date, desc);

	memset(&cap, 0, sizeof(cap));
	cap.capability = DRM_CAP_DUMB_BUFFER;
	if (IOC(fd, DRM_IOCTL_GET_CAP, &cap) == 0)
		printf("cap DUMB_BUFFER = %llu\n", (unsigned long long)cap.value);
	fflush(stdout);

	memset(&res, 0, sizeof(res));
	if (IOC(fd, DRM_IOCTL_MODE_GETRESOURCES, &res) == -1)
		errx(1, "no KMS resources (is hw.nvidiadrm.modeset=1?)");
	printf("resources: %u fbs, %u crtcs, %u connectors, %u encoders; size %ux%u .. %ux%u\n",
	    res.count_fbs, res.count_crtcs, res.count_connectors, res.count_encoders,
	    res.min_width, res.min_height, res.max_width, res.max_height);
	fflush(stdout);

	crtcs = calloc(res.count_crtcs + 1, sizeof(uint32_t));
	conns = calloc(res.count_connectors + 1, sizeof(uint32_t));
	encs = calloc(res.count_encoders + 1, sizeof(uint32_t));
	res.count_fbs = 0;
	res.fb_id_ptr = 0;
	res.crtc_id_ptr = (uintptr_t)crtcs;
	res.connector_id_ptr = (uintptr_t)conns;
	res.encoder_id_ptr = (uintptr_t)encs;
	if (IOC(fd, DRM_IOCTL_MODE_GETRESOURCES, &res) == -1)
		return (1);

	for (i = 0; i < res.count_crtcs; i++) {
		memset(&crtc, 0, sizeof(crtc));
		crtc.crtc_id = crtcs[i];
		if (IOC(fd, DRM_IOCTL_MODE_GETCRTC, &crtc) == 0)
			printf("crtc %u: fb %u pos %u,%u mode_valid %u %ux%u@%u \"%s\"\n",
			    crtc.crtc_id, crtc.fb_id, crtc.x, crtc.y, crtc.mode_valid,
			    crtc.mode.hdisplay, crtc.mode.vdisplay, crtc.mode.vrefresh,
			    crtc.mode.name);
	}
	for (i = 0; i < res.count_encoders; i++) {
		memset(&enc, 0, sizeof(enc));
		enc.encoder_id = encs[i];
		if (IOC(fd, DRM_IOCTL_MODE_GETENCODER, &enc) == 0)
			printf("encoder %u: type %u crtc %u possible_crtcs 0x%x\n",
			    enc.encoder_id, enc.encoder_type, enc.crtc_id, enc.possible_crtcs);
	}
	fflush(stdout);

	for (i = 0; i < res.count_connectors; i++) {
		/* first call probes (count_modes == 0 forces detection), second fetches */
		memset(&conn, 0, sizeof(conn));
		conn.connector_id = conns[i];
		if (IOC(fd, DRM_IOCTL_MODE_GETCONNECTOR, &conn) == -1)
			continue;
		free(modes);
		modes = calloc(conn.count_modes + 1, sizeof(*modes));
		cencs = calloc(conn.count_encoders + 1, sizeof(uint32_t));
		conn.modes_ptr = (uintptr_t)modes;
		conn.encoders_ptr = (uintptr_t)cencs;
		conn.count_props = 0;
		conn.props_ptr = conn.prop_values_ptr = 0;
		if (IOC(fd, DRM_IOCTL_MODE_GETCONNECTOR, &conn) == -1)
			continue;
		printf("connector %u: %s-%u %s, %ux%u mm, %u modes, %u encoders, encoder %u\n",
		    conn.connector_id,
		    conn.connector_type < sizeof(conn_type) / sizeof(conn_type[0]) ?
		    conn_type[conn.connector_type] : "?", conn.connector_type_id,
		    conn.connection <= 3 ? conn_state[conn.connection] : "?",
		    conn.mm_width, conn.mm_height, conn.count_modes, conn.count_encoders,
		    conn.encoder_id);
		for (j = 0; j < conn.count_modes && j < 8; j++)
			printf("    mode %u: %s %ux%u@%u clock %u flags 0x%x type 0x%x\n", j,
			    modes[j].name, modes[j].hdisplay, modes[j].vdisplay,
			    modes[j].vrefresh, modes[j].clock, modes[j].flags, modes[j].type);
		fflush(stdout);

		if (!have_mode && conn.connection == 1 && conn.count_modes > 0 &&
		    (want_conn == 0 || want_conn == conn.connector_id)) {
			usemode = modes[0];
			for (j = 0; j < conn.count_modes; j++)
				if (modes[j].type & DRM_MODE_TYPE_PREFERRED) {
					usemode = modes[j];
					break;
				}
			use_conn = conn.connector_id;
			/* pick a CRTC: the current encoder's, else the first possible one */
			for (j = 0; j < conn.count_encoders && use_crtc == 0; j++) {
				unsigned k;

				memset(&enc, 0, sizeof(enc));
				enc.encoder_id = cencs[j];
				if (IOC(fd, DRM_IOCTL_MODE_GETENCODER, &enc) == -1)
					continue;
				if (enc.crtc_id != 0) {
					use_crtc = enc.crtc_id;
					break;
				}
				for (k = 0; k < res.count_crtcs; k++)
					if (enc.possible_crtcs & (1u << k)) {
						use_crtc = crtcs[k];
						break;
					}
			}
			have_mode = (use_crtc != 0);
		}
		free(cencs);
	}

	if (!doset) {
		close(fd);
		return (0);
	}
	if (bufonly) {
		memset(&usemode, 0, sizeof(usemode));
		usemode.hdisplay = 1920;
		usemode.vdisplay = 1080;
		strlcpy(usemode.name, "bufonly", sizeof(usemode.name));
	} else if (!have_mode)
		errx(1, "no connected connector with a mode and a CRTC");

	printf("modeset: connector %u crtc %u mode %s %ux%u@%u, hold %d s\n", use_conn, use_crtc,
	    usemode.name, usemode.hdisplay, usemode.vdisplay, usemode.vrefresh, hold);
	fflush(stdout);

	if (IOC(fd, DRM_IOCTL_SET_MASTER, NULL) == -1)
		warnx("continuing without explicit master");

	struct drm_mode_create_dumb cd;
	struct drm_mode_map_dumb md;
	struct drm_mode_fb_cmd fb;
	struct drm_mode_destroy_dumb dd;
	void *map;

	memset(&cd, 0, sizeof(cd));
	cd.width = usemode.hdisplay;
	cd.height = usemode.vdisplay;
	cd.bpp = 32;
	if (IOC(fd, DRM_IOCTL_MODE_CREATE_DUMB, &cd) == -1)
		return (1);
	printf("dumb buffer: handle %u pitch %u size %llu\n", cd.handle, cd.pitch,
	    (unsigned long long)cd.size);
	fflush(stdout);

	memset(&fb, 0, sizeof(fb));
	fb.width = cd.width; fb.height = cd.height; fb.pitch = cd.pitch;
	fb.bpp = 32; fb.depth = 24; fb.handle = cd.handle;
	if (IOC(fd, DRM_IOCTL_MODE_ADDFB, &fb) == -1)
		return (1);
	printf("fb %u added\n", fb.fb_id);
	fflush(stdout);

	memset(&md, 0, sizeof(md));
	md.handle = cd.handle;
	if (IOC(fd, DRM_IOCTL_MODE_MAP_DUMB, &md) == -1)
		return (1);
	map = mmap(NULL, cd.size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, md.offset);
	if (map == MAP_FAILED)
		err(1, "mmap dumb buffer");
	printf("mapped at %p (offset 0x%llx)\n", map, (unsigned long long)md.offset);
	fflush(stdout);
	fill_bars(map, cd.width, cd.height, cd.pitch);
	printf("bars drawn\n");
	fflush(stdout);
	if (bufonly) {
		uint32_t *p = map, bad = 0, x;

		for (x = 0; x < cd.width; x++)
			if (p[x] != p[x + (size_t)(cd.height - 1) * cd.pitch / 4])
				bad++;
		printf("readback: first 0x%06x mid 0x%06x last 0x%06x, row mismatch %u\n",
		    p[0], p[cd.width / 2], p[cd.width - 1], bad);
		munmap(map, cd.size);
		IOC(fd, DRM_IOCTL_MODE_RMFB, &fb.fb_id);
		memset(&dd, 0, sizeof(dd));
		dd.handle = cd.handle;
		IOC(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &dd);
		IOC(fd, DRM_IOCTL_DROP_MASTER, NULL);
		close(fd);
		printf("bufonly done\n");
		return (0);
	}

	memset(&saved, 0, sizeof(saved));
	saved.crtc_id = use_crtc;
	IOC(fd, DRM_IOCTL_MODE_GETCRTC, &saved);

	memset(&crtc, 0, sizeof(crtc));
	crtc.crtc_id = use_crtc;
	crtc.fb_id = fb.fb_id;
	crtc.set_connectors_ptr = (uintptr_t)&use_conn;
	crtc.count_connectors = 1;
	crtc.mode = usemode;
	crtc.mode_valid = 1;
	if (IOC(fd, DRM_IOCTL_MODE_SETCRTC, &crtc) == -1)
		printf("SETCRTC FAILED\n");
	else
		printf("SETCRTC OK: colour bars should be on screen\n");
	fflush(stdout);
	sleep(hold);

	/* turn the CRTC off again (or restore what was there) */
	memset(&crtc, 0, sizeof(crtc));
	crtc.crtc_id = use_crtc;
	if (saved.mode_valid && saved.fb_id != 0) {
		crtc.fb_id = saved.fb_id;
		crtc.mode = saved.mode;
		crtc.mode_valid = 1;
		crtc.set_connectors_ptr = (uintptr_t)&use_conn;
		crtc.count_connectors = 1;
	}
	IOC(fd, DRM_IOCTL_MODE_SETCRTC, &crtc);
	munmap(map, cd.size);
	IOC(fd, DRM_IOCTL_MODE_RMFB, &fb.fb_id);
	memset(&dd, 0, sizeof(dd));
	dd.handle = cd.handle;
	IOC(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &dd);
	IOC(fd, DRM_IOCTL_DROP_MASTER, NULL);
	close(fd);
	printf("done\n");
	return (0);
}
