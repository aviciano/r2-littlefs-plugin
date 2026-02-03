/* radare - LGPL - Copyright 2026 - aviciano */

#include <r_fs.h>
#include <lfs.h>

static bool fs_littlefs_check (RFSRoot *root) {
	R_RETURN_VAL_IF_FAIL (root && root->iob.io, false);

	// littlefs has magic at block 0 offset 8: "littlefs"
	ut8 magic[8];
	if (!root->iob.read_at (root->iob.io, root->delta + 8, magic, sizeof (magic))) {
		return false;
	}

	return memcmp(magic, "littlefs", 8) == 0;
}


typedef struct {
	lfs_t fs;
	struct lfs_config cfg;
} LittlefsFS;

static int littlefs_device_read(
		const struct lfs_config *c, lfs_block_t block,
		lfs_off_t off, void *buffer, lfs_size_t size) {
	R_RETURN_VAL_IF_FAIL (c && c->context, -1);

	ut64 addr = block * c->block_size + off;
	R_LOG_DEBUG ("%s (0x%08p, 0x%08x, %u, 0x%08p)", __FUNCTION__, c, addr, size, buffer);

	RFSRoot *root = c->context;
	return r_io_read_at (root->iob.io, root->delta + addr, buffer, size) ? 0: -1;
}

static int littlefs_device_prog(
		const struct lfs_config *c, lfs_block_t block,
		lfs_off_t off, const void *buffer, lfs_size_t size) {
	R_RETURN_VAL_IF_FAIL (c && c->context, -1);

	ut64 addr = block * c->block_size + off;
	R_LOG_DEBUG  ("%s (0x%08p, 0x%08x, %u, 0x%08p)", __FUNCTION__, c, addr, size, buffer);

	RFSRoot *root = c->context;
	R_RETURN_VAL_IF_FAIL (root, -1);

	return r_io_write_at (root->iob.io, root->delta + addr, buffer, size) ? 0: -1;
}

static int littlefs_device_erase(const struct lfs_config *c, lfs_block_t block) {
	ut64 addr = block * c->block_size;
	R_RETURN_VAL_IF_FAIL (c && c->context, -1);

	R_LOG_DEBUG ("%s (0x%08p, 0x%08x, %u)", __FUNCTION__, c, addr, c->block_size);

	RFSRoot *root = c->context;
	R_RETURN_VAL_IF_FAIL (root, -1);

	ut8 *zeros = calloc (c->block_size, 1);
	if (!zeros) return -1;
	int res = r_io_write_at (root->iob.io, root->delta + addr, zeros, c->block_size) ? 0: -1;
	free (zeros);
	return res;
}

static int littlefs_device_sync(const struct lfs_config *c) {
	return 0;
}

static inline void get_littlefs_info(RFSFile *file, struct lfs_info info) {
	switch (info.type) {
		case LFS_TYPE_REG:
			file->type = 'f';
			break;
		case LFS_TYPE_DIR:
			file->type = 'd';
			break;
		default:
			file->type = '?';
	}
	file->size = info.size;
	file->time = 0;
}

static RFSFile *fs_littlefs_open(RFSRoot *root, const char *path, bool create) {
	R_LOG_DEBUG ("%s called", __FUNCTION__);
	R_RETURN_VAL_IF_FAIL (root && root->ptr, NULL);

	RFSFile *file = r_fs_file_new (root, path);
	if (!file) {
		R_LOG_ERROR ("littlefs: Failed to create RFSFile for %s", path);
		return NULL;
	}

	lfs_file_t *lfs_file = R_NEW0 (lfs_file_t);
	if (!lfs_file) {
		R_LOG_ERROR ("littlefs: Memory allocation failed for lfs_file_t");
		r_fs_file_free (file);
		return NULL;
	}

	enum lfs_open_flags flags = create
		? (LFS_O_CREAT | LFS_O_TRUNC | LFS_O_RDWR)
		: LFS_O_RDONLY;

	LittlefsFS *ctx = root->ptr;
	int err = lfs_file_open (&ctx->fs, lfs_file, path, flags);
	if (err) {
		R_LOG_ERROR ("littlefs: Failed to open %s file (errno: %d)", path, err);
		free (lfs_file);
		r_fs_file_free (file);
		return NULL;
	}

	file->ptr = lfs_file;

	struct lfs_info info;
	err = lfs_stat (&ctx->fs, path, &info);
	if (err) {
		R_LOG_ERROR ("littlefs: Failed to get %s file metadata (errno: %d)", path, err);
		file->size = lfs_file_size (&ctx->fs, lfs_file);
		file->type = 'f';
	} else {
		get_littlefs_info (file, info);
	}

	return file;
}

static int fs_littlefs_read(RFSFile *file, ut64 addr, int len) {
	R_LOG_DEBUG ("%s called", __FUNCTION__);
	R_RETURN_VAL_IF_FAIL (file && file->root && file->root->ptr, -1);

	LittlefsFS *ctx = file->root->ptr;
	lfs_file_t *lfs_file = file->ptr;

	int res = lfs_file_seek (&ctx->fs, lfs_file, addr, LFS_SEEK_SET);
	if (res < 0) {
		R_LOG_ERROR ("littlefs: Seek failed to offset 0x%"PFMT64x" (errno: %d)", addr, res);
		return -1;
	}

	// TODO lfs_soff_t lfs_dir_tell(lfs_t *lfs, lfs_dir_t *dir);

	res = lfs_file_read (&ctx->fs, lfs_file, file->data + addr, len);
	if (res < 0) {
		R_LOG_ERROR ("littlefs: Read failed at offset 0x%"PFMT64x" (errno: %d)", addr, res);
		return -1;
	}

	return res;
}

static void fs_littlefs_close(RFSFile *file) {
	R_LOG_DEBUG ("%s called", __FUNCTION__);
	R_RETURN_IF_FAIL (file && file->root && file->root->ptr);
	LittlefsFS *ctx = file->root->ptr;
	lfs_file_t *fd = file->ptr;
	lfs_file_close (&ctx->fs, fd);
	r_fs_file_free (file);
	free (fd);
}


static RList *fs_littlefs_dir(RFSRoot *root, const char *path, int view /*ignored*/) {
	R_LOG_DEBUG ("%s called %s", __FUNCTION__, path);
	LittlefsFS *ctx = root->ptr;
	if (!ctx) {
		return NULL;
	}

	RList *list = r_list_new ();
	if (!list) {
		return NULL;
	}

	lfs_dir_t dir;
	struct lfs_info info;

	int err = lfs_dir_open (&ctx->fs, &dir, path);
	if (err) {
		R_LOG_ERROR ("littlefs: Failed to open dir %s (errno: %d)", path, err);
		return list;
	}

	while ((err = lfs_dir_read (&ctx->fs, &dir, &info)) > 0) {

		if ((strncmp(info.name, ".", 1) == 0) || (strncmp(info.name, "..", 2) == 0)) {
			continue;
		}

		RFSFile *file = r_fs_file_new (root, info.name);
		get_littlefs_info (file, info);
		r_list_append (list, file);
	}


	err = lfs_dir_close (&ctx->fs, &dir);
	if (err) {
		R_LOG_ERROR ("littlefs: failed to close dir %s (errno: %d)", path, err)
			return list;
	}

	return list;
}

static bool fs_littlefs_mkdir(RFSRoot *root, const char *path) {
	R_LOG_DEBUG ("%s called %s", __FUNCTION__, path);
	R_RETURN_VAL_IF_FAIL (root && root->ptr, false);
	LittlefsFS *ctx = root->ptr;
	return lfs_mkdir (&ctx->fs, path) == 0;
}

static bool fs_littlefs_unlink(RFSRoot *root, const char *path) {
	R_LOG_DEBUG ("%s called %s", __FUNCTION__, path);
	R_RETURN_VAL_IF_FAIL (root && root->ptr, false);
	LittlefsFS *ctx = root->ptr;
	return lfs_remove (&ctx->fs, path) == 0;
}

static bool fs_littlefs_mount(RFSRoot *root) {
	R_LOG_DEBUG ("%s called", __FUNCTION__);
	R_RETURN_VAL_IF_FAIL (root, false);

	if (!fs_littlefs_check (root)) {
		R_LOG_WARN ("littlefs: Failed to check filesystem");
	}

	LittlefsFS *ctx = R_NEW0(LittlefsFS);
	if (!ctx) return false;

	ut64 flash_size = root->iob.desc_size (root->iob.io->desc);

	const lfs_size_t block_size = 4096;
	const lfs_size_t block_count =  flash_size / block_size;

	ctx->cfg.context = root;
	ctx->cfg.read = littlefs_device_read;
	ctx->cfg.prog = littlefs_device_prog;
	ctx->cfg.erase = littlefs_device_erase;
	ctx->cfg.sync = littlefs_device_sync;
	ctx->cfg.read_size = 64;
	ctx->cfg.prog_size = 64;
	ctx->cfg.block_size = block_size;
	ctx->cfg.block_count = block_count;
	ctx->cfg.cache_size = 64;
	ctx->cfg.lookahead_size = 64;
	ctx->cfg.block_cycles = 16;
	ctx->cfg.read_buffer = NULL;
	ctx->cfg.prog_buffer = NULL;
	ctx->cfg.lookahead_buffer = NULL;
	ctx->cfg.name_max = 0;
	ctx->cfg.file_max = 0;
	ctx->cfg.attr_max = 0;

	R_LOG_INFO ("littlefs: Mounting with %u blocks of %u bytes",
			ctx->cfg.block_count, ctx->cfg.block_size);

	int res = lfs_mount (&ctx->fs, &ctx->cfg);
	if (res != 0) {
		R_LOG_ERROR ("littlefs: Mount failed (errno: %d)", res);
		free(ctx);
		return false;
	}

	R_LOG_INFO ("littlefs: Successfully mounted existing filesystem");

	root->ptr = ctx;
	return true;
}

static void fs_littlefs_umount(RFSRoot *root) {
	R_LOG_DEBUG ("%s called", __FUNCTION__);
	R_RETURN_IF_FAIL (root && root->ptr);
	LittlefsFS *ctx = root->ptr;
	lfs_unmount (&ctx->fs);
	R_FREE (root->ptr);
}

static void fs_littlefs_details(RFSRoot *root, RStrBuf *sb) {
	R_RETURN_IF_FAIL (root && root->ptr && sb);

	LittlefsFS *ctx = root->ptr;
	r_strbuf_append (sb, "Type: LittleFS\n");

	struct lfs_fsinfo fsinfo;
	int err = lfs_fs_stat(&ctx->fs, &fsinfo);
	if (err == 0) {
		r_strbuf_appendf (sb, "Disk version: 0x%08x\n", fsinfo.disk_version);
		r_strbuf_appendf (sb, "Block size: %u bytes\n", fsinfo.block_size);
		r_strbuf_appendf (sb, "Block count: %u\n", fsinfo.block_count);
		r_strbuf_appendf (sb, "Name max: %u\n", fsinfo.name_max);
		r_strbuf_appendf (sb, "File max: %u\n", fsinfo.file_max);
		r_strbuf_appendf (sb, "Attr max: %u\n", fsinfo.attr_max);
		assert (fsinfo.block_size == ctx->cfg.block_size);
		assert (fsinfo.block_count == ctx->cfg.block_count);
		assert (fsinfo.name_max <= LFS_NAME_MAX);
		assert (fsinfo.file_max <= LFS_FILE_MAX);
		assert (fsinfo.attr_max <= LFS_ATTR_MAX);
	} else {
		r_strbuf_appendf(sb, "Block size: %u bytes\n", ctx->cfg.block_size);
		r_strbuf_appendf(sb, "Block count: %u\n", ctx->cfg.block_count);
	}

	r_strbuf_appendf(sb, "Total size: %u bytes\n", ctx->cfg.block_size * ctx->cfg.block_count);
	r_strbuf_appendf(sb, "Read size: %u bytes\n", ctx->cfg.read_size);
	r_strbuf_appendf(sb, "Program size: %u bytes\n", ctx->cfg.prog_size);
	r_strbuf_appendf(sb, "Cache size: %u bytes\n", ctx->cfg.cache_size);
	r_strbuf_appendf(sb, "Lookahead size: %u bytes\n", ctx->cfg.lookahead_size);
	r_strbuf_appendf(sb, "Block cycles: %u\n", ctx->cfg.block_cycles);
	r_strbuf_append (sb, "Purpose: fail-safe filesystem for microcontrollers\n");
}

RFSPlugin r_fs_plugin_littlefs = {
	.meta = {
		.name = "littlefs",
		.desc = "LITTLEFS filesystem",
		.license = "LGPL-3.0-only",
	},
	// .init = fs_littlefs_init,
	// .fini = fs_littlefs_fini,
	.open = fs_littlefs_open,
	.read = fs_littlefs_read,
	.close = fs_littlefs_close,
	.dir = fs_littlefs_dir,
	.mkdir = fs_littlefs_mkdir,
	.unlink = fs_littlefs_unlink,
	.mount = fs_littlefs_mount,
	.umount = fs_littlefs_umount,
	.details = fs_littlefs_details,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_FS,
	.data = &r_fs_plugin_littlefs,
	.version = R2_VERSION,
};
#endif

