// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
//
// firewall.gd kernel side: tracks the exec lineage of every task and checks
// access to protected files against the lineages a policy allows.
//
// A lineage is the list of executables that were exec'd on the way from init
// to a task. It is copied to the child at fork and appended to at exec, so it
// survives reparenting: a process cannot shed an ancestor by letting it exit.
#include <linux/bpf.h>
#include <linux/types.h>
#include <stdbool.h>
#include "bpf_helpers.h"
#include "bpf_tracing.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define MAX_CHAIN 32 // executables kept per lineage (a power of two)
#define MAX_WALK 12  // directory levels checked above an opened file

#define WANT_READ 1  // same bits as FMODE_READ
#define WANT_WRITE 2 // same bits as FMODE_WRITE

#define EPERM 1

// The few kernel fields that are read, relocated against the running kernel.
#define CORE __attribute__((preserve_access_index))

struct super_block {
	__u32 s_dev;
} CORE;

struct inode {
	struct super_block *i_sb;
	__u64 i_ino;
} CORE;

struct qstr {
	const unsigned char *name;
} CORE;

struct dentry {
	struct dentry *d_parent;
	struct inode *d_inode;
	struct qstr d_name;
} CORE;

struct path {
	struct dentry *dentry;
} CORE;

struct file {
	unsigned int f_mode;
	struct inode *f_inode;
	struct path f_path;
} CORE;

struct linux_binprm {
	struct file *file;
	const char *filename;
} CORE;

// exe_id names a file by filesystem and inode. dev is the kernel's encoding
// of the device number (major << 20 | minor).
struct exe_id {
	__u64 ino;
	__u32 dev;
	__u32 pad;
};

struct lineage {
	__u64 hash;  // of every executable in the lineage, in order
	__u32 depth; // executables in the lineage, may exceed MAX_CHAIN
	__u32 seeded; // how many of them the daemon read from /proc, not observed
	struct exe_id chain[MAX_CHAIN]; // the last MAX_CHAIN, as a ring
};

struct rule {
	__u32 id;
	__u32 mask; // WANT_* bits that the rule guards
};

struct allow_key {
	__u64 hash;
	__u32 rule;
	__u32 pad;
};

enum event_type {
	EVENT_EXEC = 1,
	EVENT_ACCESS = 2,
};

enum access_op {
	OP_OPEN = 1,
	OP_UNLINK = 2,
	OP_RENAME = 3,
	OP_CREATE = 4,
};

enum access_flag {
	ACCESS_UNTRACKED = 1, // the task has no lineage
	ACCESS_DENIED = 2,    // the access was refused, not only reported
};

// exec_event tells the daemon the name of an executable it has not seen.
struct exec_event {
	__u32 type;
	__u32 pid;
	struct exe_id exe;
	char filename[256];
};

// access_event reports an access to a protected file by a lineage that the
// policy does not allow.
struct access_event {
	__u32 type;
	__u32 op;
	__u32 pid;
	__u32 tid;
	__u32 uid;
	__u32 rule;
	__u32 want;
	__u32 flags;
	struct exe_id target;
	char comm[16];
	char name[64];
	struct lineage lineage;
};

// Emit the types that the daemon decodes.
const struct exec_event *unused_exec_event __attribute__((unused));
const struct access_event *unused_access_event __attribute__((unused));
const struct allow_key *unused_allow_key __attribute__((unused));

// Set by the daemon before loading: refuse what the policy does not allow.
volatile const __u8 enforcing;

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct lineage);
} lineages SEC(".maps");

// Files and directories that are guarded. A directory guards what is in it.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct exe_id);
	__type(value, struct rule);
} protected SEC(".maps");

// (rule, lineage hash) pairs that may pass.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, struct allow_key);
	__type(value, __u8);
} allowed SEC(".maps");

// Executables whose name the daemon has been told.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct exe_id);
	__type(value, __u8);
} seen SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);
} events SEC(".maps");

static __always_inline bool ident(struct inode *inode, struct exe_id *id)
{
	struct super_block *sb;

	if (!inode)
		return false;
	sb = inode->i_sb;
	if (!sb)
		return false;
	id->ino = inode->i_ino;
	id->dev = sb->s_dev;
	id->pad = 0;
	return true;
}

// mix must match lineage.Mix in the daemon.
static __always_inline __u64 mix(__u64 h, const struct exe_id *id)
{
	h ^= id->ino;
	h *= 0xff51afd7ed558ccdULL;
	h ^= h >> 33;
	h ^= id->dev;
	h *= 0xc4ceb9fe1a85ec53ULL;
	h ^= h >> 33;
	return h;
}

SEC("tp_btf/task_newtask")
int BPF_PROG(on_fork, struct task_struct *child, __u64 clone_flags)
{
	struct lineage *from, *to;

	from = bpf_task_storage_get(&lineages, bpf_get_current_task_btf(), 0, 0);
	if (!from)
		return 0;
	to = bpf_task_storage_get(&lineages, child, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!to)
		return 0;
	__builtin_memcpy(to, from, sizeof(*to));
	return 0;
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(on_exec, struct task_struct *task, int old_pid, struct linux_binprm *bprm)
{
	struct exec_event *e;
	struct lineage *l;
	struct exe_id id;
	struct file *f;
	__u8 one = 1;

	f = bprm->file;
	if (!f || !ident(f->f_inode, &id))
		return 0;

	l = bpf_task_storage_get(&lineages, task, 0, 0);
	if (l) {
		l->chain[l->depth & (MAX_CHAIN - 1)] = id;
		l->depth++;
		l->hash = mix(l->hash, &id);
	}

	if (bpf_map_update_elem(&seen, &id, &one, BPF_NOEXIST))
		return 0;
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		bpf_map_delete_elem(&seen, &id);
		return 0;
	}
	e->type = EVENT_EXEC;
	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->exe = id;
	e->filename[0] = 0;
	bpf_probe_read_kernel_str(e->filename, sizeof(e->filename), bprm->filename);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// check reports whether an access to d must be refused. want is the WANT_*
// bits of the access. d may be a dentry with no inode (a file to be created).
static __always_inline bool check(struct dentry *d, __u32 want, __u32 op)
{
	struct dentry *first = d, *parent;
	struct access_event *e;
	struct allow_key key;
	struct rule *r = 0;
	struct lineage *l;
	struct exe_id id;
	__u64 pid_tgid;
	__u32 rule;
	int i;

	if (!d || !want)
		return false;

	for (i = 0; i < MAX_WALK; i++) {
		if (ident(d->d_inode, &id)) {
			r = bpf_map_lookup_elem(&protected, &id);
			if (r && (r->mask & want))
				break;
			r = 0;
		}
		parent = d->d_parent;
		if (!parent || parent == d)
			break;
		d = parent;
	}
	if (!r)
		return false;
	rule = r->id;

	l = bpf_task_storage_get(&lineages, bpf_get_current_task_btf(), 0, 0);
	if (l) {
		key.hash = l->hash;
		key.rule = rule;
		key.pad = 0;
		if (bpf_map_lookup_elem(&allowed, &key))
			return false;
	}

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return enforcing;
	pid_tgid = bpf_get_current_pid_tgid();
	e->type = EVENT_ACCESS;
	e->op = op;
	e->pid = pid_tgid >> 32;
	e->tid = (__u32)pid_tgid;
	e->uid = (__u32)bpf_get_current_uid_gid();
	e->rule = rule;
	e->want = want;
	e->flags = enforcing ? ACCESS_DENIED : 0;
	if (!ident(first->d_inode, &e->target))
		__builtin_memset(&e->target, 0, sizeof(e->target));
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	e->name[0] = 0;
	bpf_probe_read_kernel_str(e->name, sizeof(e->name), first->d_name.name);
	if (l) {
		__builtin_memcpy(&e->lineage, l, sizeof(e->lineage));
	} else {
		__builtin_memset(&e->lineage, 0, sizeof(e->lineage));
		e->flags |= ACCESS_UNTRACKED;
	}
	bpf_ringbuf_submit(e, 0);
	return enforcing;
}

// Every hook exists twice. The lsm/ programs can refuse an access, and load
// only where the kernel was booted with "bpf" in its lsm= list. The fentry/
// programs can only report, and load anywhere. The daemon loads one set.

SEC("lsm/file_open")
int BPF_PROG(lsm_file_open, struct file *file)
{
	return check(file->f_path.dentry, file->f_mode & (WANT_READ | WANT_WRITE), OP_OPEN) ? -EPERM : 0;
}

SEC("fentry/security_file_open")
int BPF_PROG(audit_file_open, struct file *file)
{
	check(file->f_path.dentry, file->f_mode & (WANT_READ | WANT_WRITE), OP_OPEN);
	return 0;
}

SEC("lsm/inode_unlink")
int BPF_PROG(lsm_inode_unlink, struct inode *dir, struct dentry *dentry)
{
	return check(dentry, WANT_WRITE, OP_UNLINK) ? -EPERM : 0;
}

SEC("fentry/security_inode_unlink")
int BPF_PROG(audit_inode_unlink, struct inode *dir, struct dentry *dentry)
{
	check(dentry, WANT_WRITE, OP_UNLINK);
	return 0;
}

SEC("lsm/inode_rename")
int BPF_PROG(lsm_inode_rename, struct inode *old_dir, struct dentry *old_dentry,
	     struct inode *new_dir, struct dentry *new_dentry)
{
	if (check(old_dentry, WANT_WRITE, OP_RENAME))
		return -EPERM;
	return check(new_dentry, WANT_WRITE, OP_RENAME) ? -EPERM : 0;
}

SEC("fentry/security_inode_rename")
int BPF_PROG(audit_inode_rename, struct inode *old_dir, struct dentry *old_dentry,
	     struct inode *new_dir, struct dentry *new_dentry)
{
	check(old_dentry, WANT_WRITE, OP_RENAME);
	check(new_dentry, WANT_WRITE, OP_RENAME);
	return 0;
}

SEC("lsm/inode_create")
int BPF_PROG(lsm_inode_create, struct inode *dir, struct dentry *dentry)
{
	return check(dentry, WANT_WRITE, OP_CREATE) ? -EPERM : 0;
}

SEC("fentry/security_inode_create")
int BPF_PROG(audit_inode_create, struct inode *dir, struct dentry *dentry)
{
	check(dentry, WANT_WRITE, OP_CREATE);
	return 0;
}
