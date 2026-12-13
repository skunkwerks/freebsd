// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2020 iXsystems, Inc.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHORS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHORS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 */

#include <sys/types.h>
#include <sys/errno.h>
#include <sys/nvpair.h>
#include <sys/spa_impl.h>
#include <sys/vdev_os.h>
#include <sys/zfs_vfsops.h>
#include <sys/zone.h>
#include <sys/conf.h>
#include <sys/fs/zfs.h>
#include <sys/jail.h>
#include <sys/namei.h>
#include <vm/vm_pageout.h>

#include <sys/zfs_ioctl_impl.h>

int
zfs_vfs_ref(zfsvfs_t **zfvp)
{
	int error = 0;

	if (*zfvp == NULL)
		return (SET_ERROR(ESRCH));

	error = vfs_busy((*zfvp)->z_vfs, 0);
	if (error != 0) {
		*zfvp = NULL;
		error = SET_ERROR(ESRCH);
	}
	return (error);
}

boolean_t
zfs_vfs_held(zfsvfs_t *zfsvfs)
{
	return (zfsvfs->z_vfs != NULL);
}

void
zfs_vfs_rele(zfsvfs_t *zfsvfs)
{
	vfs_unbusy(zfsvfs->z_vfs);
}

static const zfs_ioc_key_t zfs_keys_nextboot[] = {
	{"command",		DATA_TYPE_STRING,	0},
	{ ZPOOL_CONFIG_POOL_GUID,		DATA_TYPE_UINT64,	0},
	{ ZPOOL_CONFIG_GUID,		DATA_TYPE_UINT64,	0}
};

/*
 * A jail with allow.zpool may build pools only from disks it can reach
 * through its own devfs.  The kernel opens vdevs by GEOM provider name and
 * by host path, so check here that each leaf disk path resolves inside the
 * jail to the device node of that provider.  File vdevs are refused, as
 * their paths would later be resolved against the host root.
 */
static int
zfs_jail_disk_check(const char *path)
{
	struct nameidata nd;
	struct vnode *vp;
	struct ucred *cred = curthread->td_ucred;
	int error;

	if (strncmp(path, "/dev/", 5) != 0)
		return (SET_ERROR(EPERM));
	/* As with geom_dev(4), no writes to disks at securelevel 2. */
	if ((error = securelevel_ge(cred, 2)) != 0)
		return (SET_ERROR(error));

	NDINIT(&nd, LOOKUP, FOLLOW | LOCKLEAF, UIO_SYSSPACE, path);
	if ((error = namei(&nd)) != 0)
		return (SET_ERROR(error));
	NDFREE_PNBUF(&nd);
	vp = nd.ni_vp;
	if (vp->v_type != VCHR || vp->v_rdev == NULL ||
	    strcmp(devtoname(vp->v_rdev), path + 5) != 0)
		error = SET_ERROR(EPERM);
	else
		error = VOP_ACCESS(vp, VREAD | VWRITE, cred, curthread);
	vput(vp);
	return (error);
}

int
zfs_jail_vdev_check(nvlist_t *nv)
{
	static const char *const keys[] = { ZPOOL_CONFIG_CHILDREN,
	    ZPOOL_CONFIG_SPARES, ZPOOL_CONFIG_L2CACHE };
	nvlist_t **child;
	const char *type, *path;
	uint_t c, children;
	int error;

	if (nvlist_lookup_string(nv, ZPOOL_CONFIG_TYPE, &type) != 0)
		return (SET_ERROR(EINVAL));

	if (strcmp(type, VDEV_TYPE_DISK) == 0) {
		if (nvlist_lookup_string(nv, ZPOOL_CONFIG_PATH, &path) != 0)
			return (SET_ERROR(EINVAL));
		return (zfs_jail_disk_check(path));
	}
	if (strcmp(type, VDEV_TYPE_ROOT) != 0 &&
	    strcmp(type, VDEV_TYPE_MIRROR) != 0 &&
	    strcmp(type, VDEV_TYPE_RAIDZ) != 0 &&
	    strcmp(type, VDEV_TYPE_DRAID) != 0 &&
	    strcmp(type, VDEV_TYPE_REPLACING) != 0 &&
	    strcmp(type, VDEV_TYPE_SPARE) != 0 &&
	    strcmp(type, VDEV_TYPE_HOLE) != 0)
		return (SET_ERROR(EPERM));

	for (int k = 0; k < sizeof (keys) / sizeof (keys[0]); k++) {
		if (nvlist_lookup_nvlist_array(nv, keys[k], &child,
		    &children) != 0)
			continue;
		for (c = 0; c < children; c++) {
			if ((error = zfs_jail_vdev_check(child[c])) != 0)
				return (error);
		}
	}
	return (0);
}

/*
 * Hand a pool created by a jail with allow.zpool to that jail, as if the
 * host had added its root dataset to zfs.dataset.
 */
int
zfs_jail_pool_claim(const char *pool)
{
	int error;

	error = zone_dataset_attach(kcred, pool,
	    curthread->td_ucred->cr_prison->pr_id);
	return (error == EEXIST ? 0 : error);
}

/*
 * Drop the claim when the jail exports or destroys the pool, so that a
 * later host pool of the same name is not visible to the jail.
 */
void
zfs_jail_pool_release(const char *pool)
{

	(void) zone_dataset_detach(kcred, pool,
	    curthread->td_ucred->cr_prison->pr_id);
}

static int
zfs_ioc_jail(zfs_cmd_t *zc)
{

	return (zone_dataset_attach(curthread->td_ucred, zc->zc_name,
	    (int)zc->zc_zoneid));
}

static int
zfs_ioc_unjail(zfs_cmd_t *zc)
{

	return (zone_dataset_detach(curthread->td_ucred, zc->zc_name,
	    (int)zc->zc_zoneid));
}

static int
zfs_ioc_nextboot(const char *unused, nvlist_t *innvl, nvlist_t *outnvl)
{
	char name[MAXNAMELEN];
	spa_t *spa;
	vdev_t *vd;
	const char *command;
	uint64_t pool_guid;
	uint64_t vdev_guid;
	int error;

	if (nvlist_lookup_uint64(innvl,
	    ZPOOL_CONFIG_POOL_GUID, &pool_guid) != 0)
		return (EINVAL);
	if (nvlist_lookup_uint64(innvl,
	    ZPOOL_CONFIG_GUID, &vdev_guid) != 0)
		return (EINVAL);
	if (nvlist_lookup_string(innvl,
	    "command", &command) != 0)
		return (EINVAL);

	spa_namespace_enter(FTAG);
	spa = spa_by_guid(pool_guid, vdev_guid);
	if (spa != NULL)
		strcpy(name, spa_name(spa));
	spa_namespace_exit(FTAG);
	if (spa == NULL)
		return (ENOENT);

	if ((error = spa_open(name, &spa, FTAG)) != 0)
		return (error);
	spa_vdev_state_enter(spa, SCL_ALL);
	vd = spa_lookup_by_guid(spa, vdev_guid, B_TRUE);
	if (vd == NULL) {
		(void) spa_vdev_state_exit(spa, NULL, ENXIO);
		spa_close(spa, FTAG);
		return (ENODEV);
	}
	error = vdev_label_write_pad2(vd, command, strlen(command));
	(void) spa_vdev_state_exit(spa, NULL, 0);
	txg_wait_synced(spa->spa_dsl_pool, 0);
	spa_close(spa, FTAG);
	return (error);
}

/* Update the VFS's cache of mountpoint properties */
void
zfs_ioctl_update_mount_cache(const char *dsname)
{
	zfsvfs_t *zfsvfs;

	if (getzfsvfs(dsname, &zfsvfs) == 0) {
		struct mount *mp = zfsvfs->z_vfs;
		VFS_STATFS(mp, &mp->mnt_stat);
		zfs_vfs_rele(zfsvfs);
	}
	/*
	 * Ignore errors; we can't do anything useful if either getzfsvfs or
	 * VFS_STATFS fails.
	 */
}

uint64_t
zfs_max_nvlist_src_size_os(void)
{
	if (zfs_max_nvlist_src_size != 0)
		return (zfs_max_nvlist_src_size);

	return (ptob(vm_page_max_user_wired) / 4);
}

void
zfs_ioctl_init_os(void)
{
	zfs_ioctl_register_dataset_nolog(ZFS_IOC_JAIL, zfs_ioc_jail,
	    zfs_secpolicy_config, POOL_CHECK_NONE);
	zfs_ioctl_register_dataset_nolog(ZFS_IOC_UNJAIL, zfs_ioc_unjail,
	    zfs_secpolicy_config, POOL_CHECK_NONE);
	zfs_ioctl_register("fbsd_nextboot", ZFS_IOC_NEXTBOOT,
	    zfs_ioc_nextboot, zfs_secpolicy_config, NO_NAME,
	    POOL_CHECK_NONE, B_FALSE, B_FALSE, zfs_keys_nextboot, 3);

}
