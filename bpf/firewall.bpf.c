// SPDX-License-Identifier: (GPL-2.0-only OR AGPL-3.0-only)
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

char LICENSE[] SEC("license") = "GPL";

#define MAX_CHAIN 32 // executables kept per lineage (a power of two)
#define MAX_WALK 12  // directory levels checked above an opened file
#define ARG_WINDOW 256 // bytes of a command line that are looked at

#define WANT_READ 1  // same bits as FMODE_READ
#define WANT_WRITE 2 // same bits as FMODE_WRITE

#define EPERM 1

#define IDENTITY_DEV 0xffffffffU // no device has this number

// The few kernel fields that are read, relocated against the running kernel.
#define CORE __attribute__((preserve_access_index))

struct super_block {
	__u32 s_dev;
} CORE;

typedef struct {
	__u32 val;
} kuid_t;

struct inode {
	struct super_block *i_sb;
	__u64 i_ino;
	kuid_t i_uid;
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

struct mm_struct {
	unsigned long arg_start;
	unsigned long arg_end;
} CORE;

struct task_struct {
	struct mm_struct *mm;
} CORE;

// exe_id names a file by filesystem and inode. dev is the kernel's encoding
// of the device number (major << 20 | minor).
//
// In a lineage it can also be an identity: dev is IDENTITY_DEV and ino is a
// number made up for an executable that is root's, the first time it is run.
// An identity is passed on to the file that replaces the executable, as an
// update does, so the lineages it is in stay as they were. An executable that
// is not root's is in a lineage as its file.
struct exe_id {
	__u64 ino;
	__u32 dev;
	__u32 pad;
};

// link is one exec in a lineage: the executable, and a hash of its first
// arguments if the policy counts them for that executable, or else zero.
struct link {
	struct exe_id exe;
	__u64 args;
};

struct lineage {
	__u64 hash;  // of every link in the lineage, in order
	__u32 depth; // links in the lineage, may exceed MAX_CHAIN
	__u32 seeded; // how many of them the daemon read from /proc, not observed
	__u32 exempt; // no rule applies: it descends from an exempt lineage
	__u32 pad;
	struct link chain[MAX_CHAIN]; // the last MAX_CHAIN, as a ring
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

// exec_event tells the daemon the name of an executable it has not seen,
// or the arguments behind a hash of them that it has not seen.
struct exec_event {
	__u32 type;
	__u32 pid;
	struct link link;
	struct exe_id file; // the file, where link has an identity
	__u32 args_counted; // arguments the policy counts, or zero
	__u32 args_len;     // bytes of args that were read
	__u32 args_total;   // bytes in the whole command line
	__u32 pad;
	char filename[256];
	char args[ARG_WINDOW]; // the start of the command line, argv[0] first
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

// Set by the daemon before loading: its secret for hashes of arguments.
volatile const __u64 args_key;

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

// Hashes of the lineages that no rule applies to, nor to what they start.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u64);
	__type(value, __u8);
} exempt SEC(".maps");

// The identity of each executable that is root's and has been run, or has
// been asked about by the daemon.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, struct exe_id);
	__type(value, __u64);
} identities SEC(".maps");

// Executables whose first arguments are part of their link, and how many.
// The key is an identity.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct exe_id);
	__type(value, __u32);
} counted SEC(".maps");

// Links that the daemon has been told the name and arguments of.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct link);
	__type(value, __u8);
} seen SEC(".maps");

struct window {
	char bytes[ARG_WINDOW];
};

// Where a command line is read to: too much for the stack.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct window);
} scratch SEC(".maps");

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
static __always_inline __u64 mix(__u64 h, const struct link *link)
{
	h ^= link->exe.ino;
	h *= 0xff51afd7ed558ccdULL;
	h ^= h >> 33;
	h ^= link->exe.dev;
	h *= 0xc4ceb9fe1a85ec53ULL;
	h ^= h >> 33;
	if (link->args) {
		h ^= link->args;
		h *= 0x9e3779b97f4a7c15ULL;
		h ^= h >> 33;
	}
	return h;
}

#define ARGS_PRIME 0x100000001b3ULL
#define ARGS_END 0x100 // after each argument: no byte has this value
#define ARGS_CUT 0x1ff // the arguments did not all fit in the window

// The vendored helper definitions are older than this helper.
static long (*bpf_loop)(__u32 nr_loops, void *callback_fn, void *callback_ctx, __u64 flags) = (void *)181;

struct args_state {
	const struct window *w;
	__u32 len; // bytes of w that were read
	__u32 n;   // arguments to hash
	__u32 arg; // the argument that the next byte is in, argv[0] being 0
	__u64 a;
};

// args_byte is the body of the loop in hash_args: called through bpf_loop,
// it is verified once and not for every way through 256 bytes.
static long args_byte(__u64 i, void *data)
{
	struct args_state *st = data;
	__u8 b;

	if (i >= st->len || st->arg > st->n)
		return 1;
	b = st->w->bytes[i & (ARG_WINDOW - 1)];
	if (!b) {
		if (st->arg)
			st->a = (st->a ^ ARGS_END) * ARGS_PRIME;
		st->arg++;
	} else if (st->arg) {
		st->a = (st->a ^ b) * ARGS_PRIME;
	}
	return 0;
}

// hash_args returns the hash of the first n arguments after argv[0] in the
// command line of total bytes whose first len are in w. It is never zero. It
// must match lineage.HashArgs in the daemon.
static __always_inline __u64 hash_args(const struct window *w, __u32 len, __u32 total, __u32 n)
{
	struct args_state st = { .w = w, .len = len, .n = n, .arg = 0, .a = args_key };
	__u64 a;

	bpf_loop(ARG_WINDOW, args_byte, &st, 0);
	a = st.a;
	// Arguments past the window were not read, and the policy cannot tell
	// what they are, so such a command line matches nothing.
	if (st.arg <= n && total > len)
		a = (args_key ^ ARGS_CUT) * ARGS_PRIME;
	a ^= a >> 32;
	return a ? a : 1;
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
	__u32 zero = 0, len = 0, total = 0, n = 0, *np;
	struct window *w = 0;
	struct exec_event *e;
	struct link link = {};
	struct exe_id file;
	struct lineage *l;
	struct file *f;
	__u8 one = 1;
	__u64 *identity;

	f = bprm->file;
	if (!f || !ident(f->f_inode, &file))
		return 0;
	link.exe = file;
	if (f->f_inode->i_uid.val == 0) {
		identity = bpf_map_lookup_elem(&identities, &file);
		if (!identity) {
			// Its first run. If another CPU is at the same point, one
			// of the two numbers is kept and both use it.
			__u64 fresh = ((__u64)bpf_get_prandom_u32() << 32) | bpf_get_prandom_u32();

			bpf_map_update_elem(&identities, &file, &fresh, BPF_NOEXIST);
			identity = bpf_map_lookup_elem(&identities, &file);
		}
		if (identity) {
			link.exe.ino = *identity;
			link.exe.dev = IDENTITY_DEV;
		}
	}

	// The arguments are read here, as the kernel has just written them.
	// Later they are the process's own memory, to change as it likes.
	np = bpf_map_lookup_elem(&counted, &link.exe);
	if (np) {
		struct mm_struct *mm = task->mm;

		n = *np;
		w = bpf_map_lookup_elem(&scratch, &zero);
		if (!w || !mm)
			return 0;
		total = mm->arg_end - mm->arg_start;
		len = total;
		if (len > ARG_WINDOW)
			len = ARG_WINDOW;
		if (bpf_probe_read_user(w->bytes, len, (void *)mm->arg_start)) {
			// As if nothing fit: it matches nothing.
			len = 0;
			total = ARG_WINDOW + 1;
		}
		link.args = hash_args(w, len, total, n);
	}

	l = bpf_task_storage_get(&lineages, task, 0, 0);
	if (l) {
		l->chain[l->depth & (MAX_CHAIN - 1)] = link;
		l->depth++;
		l->hash = mix(l->hash, &link);
		// Once exempt, so is everything that is started from here.
		if (bpf_map_lookup_elem(&exempt, &l->hash))
			l->exempt = 1;
	}

	if (bpf_map_update_elem(&seen, &link, &one, BPF_NOEXIST))
		return 0;
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		bpf_map_delete_elem(&seen, &link);
		return 0;
	}
	e->type = EVENT_EXEC;
	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->link = link;
	e->file = file;
	e->args_counted = n;
	e->args_len = len;
	e->args_total = total;
	e->pad = 0;
	e->filename[0] = 0;
	bpf_probe_read_kernel_str(e->filename, sizeof(e->filename), bprm->filename);
	if (w)
		__builtin_memcpy(e->args, w->bytes, sizeof(e->args));
	else
		__builtin_memset(e->args, 0, sizeof(e->args));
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
		if (l->exempt)
			return false;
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

// handover is called when the file at from is about to be renamed onto the
// file at onto, which is how a file is replaced by its update. What the
// policy says of the old file is from then on said of the new one, with no
// moment between: its identity as an executable, and its guard. The old
// file's are taken away, as its inode can be given to another file once it is
// gone.
//
// This trusts whoever may rename onto the file with what the file is trusted
// with, which they could have written into it anyway. An identity is only
// used for a file that is root's.
static __always_inline void handover(struct dentry *from, struct dentry *onto)
{
	struct exe_id src, dst;
	__u64 *identity;
	struct rule *r;

	if (!from || !onto)
		return;
	if (!ident(from->d_inode, &src) || !ident(onto->d_inode, &dst))
		return;
	identity = bpf_map_lookup_elem(&identities, &dst);
	if (identity) {
		__u64 v = *identity;

		bpf_map_update_elem(&identities, &src, &v, BPF_ANY);
		bpf_map_delete_elem(&identities, &dst);
	}
	r = bpf_map_lookup_elem(&protected, &dst);
	if (r) {
		struct rule v = *r;

		bpf_map_update_elem(&protected, &src, &v, BPF_ANY);
		bpf_map_delete_elem(&protected, &dst);
	}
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
	if (check(new_dentry, WANT_WRITE, OP_RENAME))
		return -EPERM;
	// For an exchange of two files the kernel calls this twice, which
	// leaves both without what was said of them until the daemon next
	// reads the policy.
	handover(old_dentry, new_dentry);
	return 0;
}

SEC("fentry/security_inode_rename")
int BPF_PROG(audit_inode_rename, struct inode *old_dir, struct dentry *old_dentry,
	     struct inode *new_dir, struct dentry *new_dentry)
{
	check(old_dentry, WANT_WRITE, OP_RENAME);
	check(new_dentry, WANT_WRITE, OP_RENAME);
	handover(old_dentry, new_dentry);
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
