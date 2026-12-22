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
#define ENV_CHUNKS 128 // an environment is read in pieces of ARG_WINDOW bytes
#define ENV_MAX (ENV_CHUNKS * ARG_WINDOW) // the largest that is read

#define WANT_READ 1  // same bits as FMODE_READ
#define WANT_WRITE 2 // same bits as FMODE_WRITE
#define WANT_PIN 4   // the name itself is made, removed, moved or replaced
// In a rule's mask: what the rule guards is a program, which may write it
// itself, as an update does.
#define WANT_SELF 8
#define NAME_LEN 64  // a name that is guarded is shorter than this, by two

#define EPERM 1

#define PROT_EXEC 4
#define PTRACE_MODE_ATTACH 2
#define AF_UNIX 1
#define SUN_PATH 108 // the longest path of a socket
#define FD_WORDS 64 // words of open descriptors that are looked at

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
	struct file *exe_file;
	unsigned long arg_start;
	unsigned long arg_end;
	unsigned long env_start;
	unsigned long env_end;
} CORE;

struct ns_common {
	unsigned int inum;
} CORE;

struct mnt_namespace {
	struct ns_common ns;
} CORE;

struct user_namespace {
	struct ns_common ns;
} CORE;

struct nsproxy {
	struct mnt_namespace *mnt_ns;
} CORE;

struct cred {
	struct user_namespace *user_ns;
} CORE;

struct fdtable {
	unsigned int max_fds;
	unsigned long *open_fds;
} CORE;

struct files_struct {
	struct fdtable *fdt;
} CORE;

struct vm_area_struct {
	struct file *vm_file;
} CORE;

struct sockaddr;

struct sock_common {
	unsigned short skc_family;
} CORE;

struct sock {
	struct sock_common __sk_common;
} CORE;

struct socket {
	struct sock *sk;
} CORE;

struct sockaddr_un {
	unsigned short sun_family;
	char sun_path[108];
} CORE;

struct unix_address {
	int len;
	struct sockaddr_un name[0];
} CORE;

struct unix_sock {
	struct unix_address *addr;
	struct path path;
} CORE;

struct bpf_sock_addr_kern {
	struct sockaddr *uaddr;
} CORE;

struct task_struct {
	struct task_struct *parent; // its debugger, if it has one
	struct mm_struct *mm;
	int pid;
	int tgid;
	unsigned int ptrace;
	unsigned in_execve : 1;
	struct files_struct *files;
	struct nsproxy *nsproxy;
	const struct cred *cred;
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
	__u32 reset;  // it begins at a reset point, not at init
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
	EVENT_ENV = 3,
	EVENT_FOREIGN = 4,
	EVENT_DEBUG = 5,
};

enum env_kind {
	ENV_REFERENCE = 1, // this environment is now the reference
	ENV_RESET = 2,     // a reset point was started with the reference environment
	ENV_NONE = 3,      // a reset point was started before there was a reference
	ENV_DIFFERS = 4,   // a reset point was started with another environment
	ENV_TRACED = 5,    // a reset point was started with a debugger attached
	ENV_NAMESPACE = 6, // a reset point was started in namespaces that are not the system's
	ENV_DESCRIPTORS = 7, // a reset point was started with a descriptor open past the first three
};

// env_event reports what became of the environment of a reset point, or of
// the process that the reference environment is taken from.
struct env_event {
	__u32 type;
	__u32 kind;
	__u32 pid;
	__u32 detail; // of ENV_DESCRIPTORS: the first descriptor that it has
	struct link link;
	__u64 hash;      // of the environment, zero if it could not be read
	__u64 reference; // what it was compared to
};

// foreign_event reports that a process that runs an executable of root's, or
// of a program that the policy guards, has mapped a file that is not one of
// those as code, or has been given a debugger.
struct foreign_event {
	__u32 type;
	__u32 pid;
	struct exe_id file;
	__u32 by; // the debugger's process, or zero for a mapped file
	__u32 pad;
};

enum debug_op {
	DEBUG_ATTACH = 1,  // to attach as a debugger, or to read or write memory
	DEBUG_TRACEME = 2, // to ask the parent to be the debugger
};

// debug_event reports that a process tried to become the debugger of one
// that it may not.
struct debug_event {
	__u32 type;
	__u32 op;
	__u32 tracer;
	__u32 target;
	__u32 flags; // ACCESS_DENIED
	__u32 pad;
	char comm[16]; // of the tracer
};

enum access_op {
	OP_OPEN = 1,
	OP_UNLINK = 2,
	OP_RENAME = 3,
	OP_CREATE = 4,
	OP_CONNECT = 5,
	OP_USE = 6,
	OP_MKDIR = 7,
	OP_RMDIR = 8,
	OP_SYMLINK = 9,
	OP_LINK = 10,
	OP_MKNOD = 11,
	OP_CHANGE = 12,
};

#define RULE_PATH 0xfffffffeU // not a rule of the policy: a directory that leads to what one guards
#define RULE_DESKTOP 0xffffffffU // not a rule of the policy: the desktop's sockets

enum access_flag {
	ACCESS_UNTRACKED = 1, // the task has no lineage
	ACCESS_DENIED = 2,    // the access was refused, not only reported
	// A file put in place in a program that the policy guards, which was
	// not made there by the program or a lineage the rule allows, or was
	// written by another since.
	ACCESS_MADE = 4,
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
const struct env_event *unused_env_event __attribute__((unused));
const struct foreign_event *unused_foreign_event __attribute__((unused));
const struct debug_event *unused_debug_event __attribute__((unused));

// Set by the daemon before loading: refuse what the policy does not allow.
volatile const __u8 enforcing;

// Set by the daemon before loading: its secret for hashes of arguments and of
// environments.
volatile const __u64 args_key;

// Set by the daemon before loading: its secret for hashes of lineages, which
// is what the hash of a lineage starts from.
volatile const __u64 lineage_seed;

// Set by the daemon before loading: the system's own mount and user
// namespaces, which are the daemon's.
volatile const __u32 init_mnt_ns;
volatile const __u32 init_user_ns;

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

// Names that are guarded in a directory, whatever is there by that name, or
// nothing: a file that does not exist yet cannot be made by a program that
// could not write it. With WANT_PIN in its mask, the name is of a directory
// that leads to something guarded, and nothing but an exempt lineage can
// move it away, remove it, or put something else in its place.
struct name_key {
	struct exe_id dir;
	char name[NAME_LEN];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, struct name_key);
	__type(value, struct rule);
} names SEC(".maps");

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

// The sockets of the desktop: patterns of the paths where its compositors
// listen, in which "*" is any part of a name. A process that connects to one
// is connected to the socket of that path with ".sandbox" after it, unless
// its lineage is in desktop_allowed. The compositor has been told that what
// connects there is in a sandbox, and gives it a window and no more: it does
// not let it see the screen, type as a keyboard or draw over other windows.
//
// The paths are matched here, as a connection is made, so that a compositor
// that has just started is covered from its first client on.
#define PATH_BUF 128 // a power of two that holds SUN_PATH
#define PATTERNS 8

struct socket_path {
	char path[PATH_BUF];
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, PATTERNS);
	__type(key, __u32);
	__type(value, struct socket_path);
} desktop_patterns SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64);
	__type(value, __u8);
} desktop_allowed SEC(".maps");

// What is known of a socket: it is one that only the desktop connects to, or
// it is such a connection. A connection to the compositor that is left open
// in a program that the desktop starts, or handed to one, is of no use to
// it: only the lineages in desktop_allowed can send and receive on it.
enum {
	SOCK_LISTENER = 1,   // made by a program of the desktop, for the desktop
	SOCK_CONNECTION = 2, // to the compositor, or to such a listener
};

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, __u32);
} desktop_socks SEC(".maps");

// glob_work is what a path is matched with. It is kept with the task for the
// reasons that env_work is.
struct glob_work {
	char path[PATH_BUF];
	__u32 p, t;           // where the match is, in the pattern and the path
	__u32 star_p, star_t; // where it goes back to: the last "*", and what it stood for
	__u32 star;           // there was a "*"
	__u32 matched;
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct glob_work);
} glob_works SEC(".maps");

// Foreign code: for a process, the first file that is not root's that it
// mapped as code while it ran an executable of root's. From then on the
// process is not the program that its lineage says, so the file is a link of
// its lineage, and of those of the processes it starts. It is kept by process
// and not in the lineage, which every thread has its own copy of.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, __u32);
	__type(value, struct link);
} foreign SEC(".maps");

// Hashes of the lineages of the processes whose environment is the reference:
// what the environment of a reset point has to be.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u64);
	__type(value, __u8);
} anchors SEC(".maps");

// The hash of the reference environment, once there is one.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} reference SEC(".maps");

// What the policy says of reset points, at key 0: if not zero, one may be
// started with descriptors open past the first three.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} descriptors SEC(".maps");

// Reset points: started with the reference environment, one of these begins
// a lineage of its own, whatever started it.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct link);
	__type(value, __u8);
} resets SEC(".maps");

// Hashes of the names of the variables that an environment may have, lack or
// have another value for, and still be the reference environment.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u64);
	__type(value, __u8);
} env_except SEC(".maps");

// Executables whose first arguments are part of their link, and how many.
// The key is an identity.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct exe_id);
	__type(value, __u32);
} counted SEC(".maps");

// Who made a file: the hash of the lineage of the process that made it, and
// the executable that process ran, or nothing for one that had mapped foreign
// code. A write by any process with another lineage takes it away. It is what
// says that a file put in place in a program that the policy guards, as an
// update does, has been written by nothing but what may write the program.
// Every file that is made is noted, over what was noted of an inode that had
// the number before, so the oldest notes are let go.
struct made {
	__u64 hash;
	struct exe_id exe;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct exe_id);
	__type(value, struct made);
} made SEC(".maps");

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

#define ENV_FINAL 0xd6e8feb86659fd93ULL

static __always_inline __u64 env_final(__u64 x)
{
	x ^= x >> 32;
	x *= ENV_FINAL;
	x ^= x >> 32;
	return x;
}

// env_work is what hash_env works with. It is kept with the task and not on
// the stack: there the verifier follows every value that a hash can take, and
// does not finish. Nor is it kept per CPU, where another process that starts
// on the same CPU could swap a piece of its environment for one of this.
struct env_work {
	struct window w;
	__u64 start;  // where the environment is, in the process
	__u32 total;  // its length
	__u32 len;    // bytes of it in w
	__u64 h;      // hash of the variable that the next byte is in
	__u64 name;   // hash of its name, once the name has ended
	__u32 named;  // the name has ended
	__u32 any;    // the variable has a byte
	__u64 sum;    // of the hashes of the variables
	__u32 n;      // variables in sum
	__u32 failed; // a piece could not be read
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct env_work);
} env_works SEC(".maps");

struct env_state {
	struct env_work *s;
};

static long env_byte(__u64 i, void *data)
{
	struct env_work *st = ((struct env_state *)data)->s;
	__u64 name;
	__u8 b;

	if (i >= st->len)
		return 1;
	b = st->w.bytes[i & (ARG_WINDOW - 1)];
	if (b) {
		if (b == '=' && !st->named) {
			st->named = 1;
			st->name = st->h;
		}
		st->h = (st->h ^ b) * ARGS_PRIME;
		st->any = 1;
		return 0;
	}
	if (st->any) {
		name = env_final(st->named ? st->name : st->h);
		if (!bpf_map_lookup_elem(&env_except, &name)) {
			// A sum, of odd numbers: a variable that is there twice
			// does not cancel itself out, as it would in an xor.
			st->sum += env_final(st->h) | 1;
			st->n++;
		}
	}
	st->h = args_key;
	st->named = 0;
	st->any = 0;
	return 0;
}

static long env_chunk(__u64 i, void *data)
{
	struct env_work *st = ((struct env_state *)data)->s;
	__u32 off = i * ARG_WINDOW, len;

	if (off >= st->total)
		return 1;
	len = st->total - off;
	if (len > ARG_WINDOW)
		len = ARG_WINDOW;
	if (bpf_probe_read_user(st->w.bytes, len, (void *)(st->start + off))) {
		st->failed = 1;
		return 1;
	}
	st->len = len;
	bpf_loop(ARG_WINDOW, env_byte, data, 0);
	return 0;
}

// hash_env returns a hash of the environment that task was started with: of
// its variables whatever their order, but for those that the policy excepts.
// It is zero if the environment is too long or cannot be read, and that is
// the hash of no environment. It must match lineage.HashEnv in the daemon.
static __always_inline __u64 hash_env(struct task_struct *task)
{
	struct mm_struct *mm = task->mm;
	struct env_state st = {};
	struct env_work *s;
	__u64 total, e = 0;

	if (!mm)
		return 0;
	s = bpf_task_storage_get(&env_works, task, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!s)
		return 0;
	total = mm->env_end - mm->env_start;
	if (total <= ENV_MAX) {
		s->start = mm->env_start;
		s->total = total;
		s->len = 0;
		s->h = args_key;
		s->name = 0;
		s->named = 0;
		s->any = 0;
		s->sum = 0;
		s->n = 0;
		s->failed = 0;
		st.s = s;
		bpf_loop(ENV_CHUNKS, env_chunk, &st, 0);
		if (!s->failed) {
			e = env_final(s->sum + (__u64)s->n * 0x9e3779b97f4a7c15ULL);
			if (!e)
				e = 1;
		}
	}
	bpf_task_storage_delete(&env_works, task);
	return e;
}

static __always_inline void report_env(__u32 kind, const struct link *link, __u64 hash, __u64 ref, __u32 detail)
{
	struct env_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);

	if (!e)
		return;
	e->type = EVENT_ENV;
	e->kind = kind;
	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->detail = detail;
	e->link = *link;
	e->hash = hash;
	e->reference = ref;
	bpf_ringbuf_submit(e, 0);
}

static __always_inline void append(struct lineage *l, const struct link *link)
{
	l->chain[l->depth & (MAX_CHAIN - 1)] = *link;
	l->depth++;
	l->hash = mix(l->hash, link);
}

// again reports whether link is the last of l.
static __always_inline bool again(struct lineage *l, const struct link *link)
{
	struct link *last;

	if (!l->depth)
		return false;
	last = &l->chain[(l->depth - 1) & (MAX_CHAIN - 1)];
	return last->exe.ino == link->exe.ino && last->exe.dev == link->exe.dev && last->args == link->args;
}

// in_execve reports whether task is in the middle of an exec. The field is a
// bit, and where it is depends on the kernel.
static __always_inline bool in_execve(struct task_struct *task)
{
	unsigned long long v = 0;

	bpf_probe_read_kernel(&v, __builtin_preserve_field_info(task->in_execve, 1),
			      (void *)task + __builtin_preserve_field_info(task->in_execve, 0));
	v <<= __builtin_preserve_field_info(task->in_execve, 4);
	v >>= __builtin_preserve_field_info(task->in_execve, 5);
	return v;
}

#define NO_PROGRAM 0xffffffffU

// program_of returns the rule of the program that the policy guards which d
// is a part of: a file or directory that the rule names, or one in it. It is
// NO_PROGRAM if d is not part of one.
static __noinline __u32 program_of(struct dentry *d)
{
	struct dentry *parent;
	struct name_key nk;
	struct exe_id id;
	struct rule *r;
	int i;

	if (!d)
		return NO_PROGRAM;
	for (i = 0; i < MAX_WALK; i++) {
		if (ident(d->d_inode, &id)) {
			r = bpf_map_lookup_elem(&protected, &id);
			if (r && (r->mask & WANT_SELF))
				return r->id;
		}
		parent = d->d_parent;
		if (!parent || parent == d)
			break;
		if (ident(parent->d_inode, &nk.dir)) {
			__builtin_memset(nk.name, 0, sizeof(nk.name));
			bpf_probe_read_kernel_str(nk.name, sizeof(nk.name), d->d_name.name);
			r = bpf_map_lookup_elem(&names, &nk);
			if (r && (r->mask & WANT_SELF))
				return r->id;
		}
		d = parent;
	}
	return NO_PROGRAM;
}

// exe_file returns the executable that task runs.
static __always_inline struct file *exe_file(struct task_struct *task)
{
	struct mm_struct *mm = task->mm;

	return mm ? mm->exe_file : 0;
}

// is_self reports whether the current process is the program of rule: it
// runs an executable that is part of it, has mapped no code that is not, and
// has no debugger, which could make it do anything.
static __always_inline bool is_self(__u32 rule)
{
	struct task_struct *task = bpf_get_current_task_btf();
	__u32 tgid = task->tgid;
	struct file *exe;

	if (rule == NO_PROGRAM || task->ptrace || bpf_map_lookup_elem(&foreign, &tgid))
		return false;
	exe = exe_file(task);
	return exe && program_of(exe->f_path.dentry) == rule;
}

// writer returns the hash of the lineage of the current process, with what
// it has mapped that is foreign, and sets foreign if there is that. It is
// zero for a process with no lineage.
static __always_inline __u64 writer(bool *foreign_code)
{
	struct task_struct *task = bpf_get_current_task_btf();
	__u32 tgid = task->tgid;
	struct lineage *l;
	struct link *f;

	*foreign_code = false;
	l = bpf_task_storage_get(&lineages, task, 0, 0);
	if (!l)
		return 0;
	f = bpf_map_lookup_elem(&foreign, &tgid);
	if (f) {
		*foreign_code = true;
		return mix(l->hash, f);
	}
	return l->hash;
}

// note_made notes who made inode, which has just been made.
static __always_inline void note_made(struct inode *inode)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct made m = {};
	struct exe_id id;
	struct file *exe;
	bool foreign_code;

	if (!ident(inode, &id))
		return;
	m.hash = writer(&foreign_code);
	if (!m.hash) {
		bpf_map_delete_elem(&made, &id);
		return;
	}
	exe = exe_file(task);
	if (!foreign_code && !task->ptrace && exe)
		ident(exe->f_inode, &m.exe);
	bpf_map_update_elem(&made, &id, &m, BPF_ANY);
}

// written is called when the current process writes inode, or changes it: if
// another made it, it is no longer only theirs.
static __always_inline void written(struct inode *inode)
{
	struct exe_id id;
	struct made *m;
	bool foreign_code;

	if (!ident(inode, &id))
		return;
	m = bpf_map_lookup_elem(&made, &id);
	if (m && m->hash != writer(&foreign_code))
		bpf_map_delete_elem(&made, &id);
}

// debugged is called when tracer becomes the debugger of target, or may read
// and write its memory. A program of root's, or one the policy guards, is
// then no longer what its lineage says, as it is when it maps foreign code:
// the debugger's executable is a link of its lineage, and of what it starts.
static __always_inline void debugged(struct task_struct *target, struct task_struct *tracer)
{
	struct foreign_event *e;
	struct link link = {};
	struct lineage *l;
	struct file *exe;
	__u32 tgid;

	if (!target || !tracer || target->tgid == tracer->tgid)
		return;
	l = bpf_task_storage_get(&lineages, target, 0, 0);
	if (!l || !l->depth || l->chain[(l->depth - 1) & (MAX_CHAIN - 1)].exe.dev != IDENTITY_DEV)
		return;
	exe = exe_file(tracer);
	if (!exe || !ident(exe->f_inode, &link.exe))
		return;
	tgid = target->tgid;
	if (bpf_map_update_elem(&foreign, &tgid, &link, BPF_NOEXIST))
		return;
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return;
	e->type = EVENT_FOREIGN;
	e->pid = tgid;
	e->file = link.exe;
	e->by = tracer->tgid;
	e->pad = 0;
	bpf_ringbuf_submit(e, 0);
}

// mapped is called when the current process maps file as code. A program of
// root's that maps a file that is not root's is no longer that program: a
// library that was put in its way, or a program that the loader was asked to
// run. The mappings of an exec itself are of the next program, which gets its
// own link. A program that the policy guards may map its own files too.
static __always_inline void mapped(struct file *file)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct foreign_event *e;
	struct link link = {};
	struct inode *inode;
	struct lineage *l;
	struct file *exe;
	__u32 tgid, program;

	if (!file)
		return;
	inode = file->f_inode;
	if (!inode || inode->i_uid.val == 0 || !ident(inode, &link.exe))
		return;
	if (in_execve(task))
		return;
	l = bpf_task_storage_get(&lineages, task, 0, 0);
	if (!l || !l->depth || l->chain[(l->depth - 1) & (MAX_CHAIN - 1)].exe.dev != IDENTITY_DEV)
		return;
	program = program_of(file->f_path.dentry);
	if (program != NO_PROGRAM) {
		exe = exe_file(task);
		if (exe && program_of(exe->f_path.dentry) == program)
			return;
	}
	tgid = task->tgid;
	if (bpf_map_update_elem(&foreign, &tgid, &link, BPF_NOEXIST))
		return;
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return;
	e->type = EVENT_FOREIGN;
	e->pid = tgid;
	e->file = link.exe;
	e->by = 0;
	e->pad = 0;
	bpf_ringbuf_submit(e, 0);
}

struct fd_state {
	__u64 open_fds; // where the kernel keeps the open descriptors, a bit each
	__u32 max;      // how many there can be
	int fd;         // the one found
};

// fd_word is the body of the loop in first_descriptor: called through
// bpf_loop, it is verified once and not for every word.
static long fd_word(__u64 i, void *data)
{
	struct fd_state *st = data;
	__u64 w = 0;

	if (i * 64 >= st->max)
		return 1;
	if (bpf_probe_read_kernel(&w, sizeof(w), (void *)(st->open_fds + i * 8))) {
		st->fd = i * 64;
		return 1;
	}
	if (i == 0)
		w &= ~7ULL;
	if (!w)
		return 0;
	// The lowest bit that is set: the bits below it, counted.
	w = (w & -w) - 1;
	w = w - ((w >> 1) & 0x5555555555555555ULL);
	w = (w & 0x3333333333333333ULL) + ((w >> 2) & 0x3333333333333333ULL);
	w = (w + (w >> 4)) & 0x0f0f0f0f0f0f0f0fULL;
	st->fd = i * 64 + ((w * 0x0101010101010101ULL) >> 56);
	return 1;
}

// first_descriptor returns the lowest descriptor past the first three that
// task has open, or a negative number if it has none. A table too large to
// look through counts as having one.
static __always_inline int first_descriptor(struct task_struct *task)
{
	struct files_struct *files = task->files;
	struct fd_state st = { .fd = -1 };
	struct fdtable *fdt;

	if (!files)
		return -1;
	fdt = files->fdt;
	if (!fdt)
		return FD_WORDS * 64;
	st.max = fdt->max_fds;
	if (st.max > FD_WORDS * 64)
		return FD_WORDS * 64;
	st.open_fds = (__u64)fdt->open_fds;
	bpf_loop(FD_WORDS, fd_word, &st, 0);
	return st.fd;
}

// in_system_namespaces reports whether task sees the files that the system
// does: it is in the mount and user namespaces of the daemon.
static __always_inline bool in_system_namespaces(struct task_struct *task)
{
	struct nsproxy *nsproxy = task->nsproxy;
	const struct cred *cred = task->cred;
	struct mnt_namespace *mnt;
	struct user_namespace *user;

	if (!nsproxy || !cred || !init_mnt_ns || !init_user_ns)
		return false;
	mnt = nsproxy->mnt_ns;
	user = cred->user_ns;
	if (!mnt || !user)
		return false;
	return mnt->ns.inum == init_mnt_ns && user->ns.inum == init_user_ns;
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
	if (child->pid == child->tgid) {
		// A process, with a copy of the memory of the one that starts
		// it, and so of what that one mapped.
		struct task_struct *parent = bpf_get_current_task_btf();
		__u32 tgid = child->tgid, ptgid = parent->tgid;
		struct link *f;

		bpf_map_delete_elem(&foreign, &tgid);
		f = bpf_map_lookup_elem(&foreign, &ptgid);
		if (f) {
			struct link link = *f;

			append(to, &link);
		}
	}
	return 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(on_exit, struct task_struct *task)
{
	__u32 tgid = task->tgid;

	if (task->pid == task->tgid)
		bpf_map_delete_elem(&foreign, &tgid);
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
	// An executable of root's, or of a program that the policy guards, is
	// an identity, which an update passes on. One that has an identity
	// already has been given one by an update, or by the daemon.
	identity = bpf_map_lookup_elem(&identities, &file);
	if (!identity && (f->f_inode->i_uid.val == 0 || program_of(f->f_path.dentry) != NO_PROGRAM)) {
		// Its first run. If another CPU is at the same point, one of the
		// two numbers is kept and both use it.
		__u64 fresh = ((__u64)bpf_get_prandom_u32() << 32) | bpf_get_prandom_u32();

		bpf_map_update_elem(&identities, &file, &fresh, BPF_NOEXIST);
		identity = bpf_map_lookup_elem(&identities, &file);
	}
	if (identity) {
		link.exe.ino = *identity;
		link.exe.dev = IDENTITY_DEV;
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
		__u32 tgid = task->tgid, why = 0, detail = 0;
		struct link *foreign_link;
		bool fresh = false;

		// What the last program mapped is of the history of this one.
		foreign_link = bpf_map_lookup_elem(&foreign, &tgid);
		if (foreign_link) {
			struct link was = *foreign_link;

			append(l, &was);
			bpf_map_delete_elem(&foreign, &tgid);
		}

		// A reset point that is started with the reference environment
		// is what it would be started by anything, so what started it is
		// forgotten: its lineage begins with itself.
		if (bpf_map_lookup_elem(&resets, &link)) {
			__u64 env = hash_env(task);
			__u64 *ref = bpf_map_lookup_elem(&reference, &zero);
			__u64 want = ref ? *ref : 0;

			__u32 *any;
			int fd;

			// What started it has no other way into it either: it is
			// not its debugger, it did not choose the files that it
			// sees, and it left it nothing open but the first three.
			if (!want)
				why = ENV_NONE;
			else if (!env || env != want)
				why = ENV_DIFFERS;
			else if (task->ptrace)
				why = ENV_TRACED;
			else if (!in_system_namespaces(task))
				why = ENV_NAMESPACE;
			else if ((fd = first_descriptor(task)) >= 0 &&
				 !((any = bpf_map_lookup_elem(&descriptors, &zero)) && *any)) {
				why = ENV_DESCRIPTORS;
				detail = fd;
			} else
				why = ENV_RESET;
			fresh = why == ENV_RESET;
			report_env(why, &link, env, want, detail);
		}
		if (fresh) {
			l->chain[0] = link;
			l->depth = 1;
			l->hash = mix(lineage_seed, &link);
			l->seeded = 0;
			l->exempt = 0;
			l->reset = 1;
		} else if (!again(l, &link) || bpf_map_lookup_elem(&resets, &link)) {
			// A program that execs itself, with the arguments that
			// it had if they are counted, is what it was: but not a
			// reset point, which was just found not to be one now.
			append(l, &link);
		}
		// Once exempt, so is everything that is started from here.
		if (bpf_map_lookup_elem(&exempt, &l->hash))
			l->exempt = 1;
		// The environment of this process is the reference from now on.
		if (bpf_map_lookup_elem(&anchors, &l->hash)) {
			__u64 env = hash_env(task);

			if (env) {
				bpf_map_update_elem(&reference, &zero, &env, BPF_ANY);
				report_env(ENV_REFERENCE, &link, env, env, 0);
			}
		}
		// A program that is started under a debugger has had one from
		// its first instruction.
		if (task->ptrace)
			debugged(task, task->parent);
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

// refuse reports an access to first that the policy does not allow, and
// returns whether it is refused, which it is when enforcing. l and f are the
// lineage of the current task and what it mapped that is foreign, if it has
// them.
static __always_inline bool refuse(struct dentry *first, __u32 rule, __u32 want, __u32 op, __u32 flags,
				   struct lineage *l, struct link *f)
{
	struct access_event *e;
	__u64 pid_tgid;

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
	e->want = want & (WANT_READ | WANT_WRITE);
	e->flags = flags | (enforcing ? ACCESS_DENIED : 0);
	if (!ident(first->d_inode, &e->target))
		__builtin_memset(&e->target, 0, sizeof(e->target));
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	e->name[0] = 0;
	bpf_probe_read_kernel_str(e->name, sizeof(e->name), first->d_name.name);
	if (l) {
		__builtin_memcpy(&e->lineage, l, sizeof(e->lineage));
		if (f) {
			struct link link = *f;

			append(&e->lineage, &link);
		}
	} else {
		__builtin_memset(&e->lineage, 0, sizeof(e->lineage));
		e->flags |= ACCESS_UNTRACKED;
	}
	bpf_ringbuf_submit(e, 0);
	return enforcing;
}

// check reports whether an access to d must be refused. want is the WANT_*
// bits of the access. d may be a dentry with no inode (a file to be created).
static __always_inline bool check(struct dentry *d, __u32 want, __u32 op)
{
	struct dentry *first = d, *parent;
	struct allow_key key;
	struct rule *r = 0;
	struct link *f = 0;
	struct lineage *l;
	struct name_key nk;
	struct exe_id id;
	__u32 rule, tgid, mask;
	bool pinned = false;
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
		if (ident(parent->d_inode, &nk.dir)) {
			__builtin_memset(nk.name, 0, sizeof(nk.name));
			bpf_probe_read_kernel_str(nk.name, sizeof(nk.name), d->d_name.name);
			r = bpf_map_lookup_elem(&names, &nk);
			if (r) {
				// Only the name that the access is of can be pinned:
				// what is under it is not guarded by that.
				if (i == 0 && (r->mask & want & WANT_PIN)) {
					pinned = true;
					break;
				}
				if (r->mask & want & (WANT_READ | WANT_WRITE))
					break;
			}
			r = 0;
		}
		d = parent;
	}
	if (!r)
		return false;
	rule = pinned ? RULE_PATH : r->id;
	mask = r->mask;

	l = bpf_task_storage_get(&lineages, bpf_get_current_task_btf(), 0, 0);
	if (l) {
		if (l->exempt)
			return false;
		tgid = bpf_get_current_pid_tgid() >> 32;
		f = bpf_map_lookup_elem(&foreign, &tgid);
		key.hash = f ? mix(l->hash, f) : l->hash;
		key.rule = rule;
		key.pad = 0;
		if (bpf_map_lookup_elem(&allowed, &key))
			return false;
	}
	// A program that the policy guards may write itself: that is how it
	// updates. Not the directories that lead to it, which nothing moves.
	if (!pinned && (mask & WANT_SELF) && is_self(rule))
		return false;
	return refuse(first, rule, want, op, 0, l, f);
}

// put_in_place reports whether moving or linking the file at from to the
// name at to must be refused, though the lineage may write there: a file that
// becomes part of a program the policy guards has to have been made by that
// program, or by a lineage that its rule allows, and written by nothing else
// since. Otherwise what is put in place could be what another program wrote
// into the file between its being made and being moved, as an update does.
static __always_inline bool put_in_place(struct dentry *from, struct dentry *to, __u32 op)
{
	struct task_struct *task = bpf_get_current_task_btf();
	__u32 rule, tgid;
	struct allow_key key;
	struct exe_id src, me;
	struct link *f;
	struct lineage *l;
	struct file *exe;
	struct made *m;

	if (!from || !to)
		return false;
	rule = program_of(to);
	if (rule == NO_PROGRAM)
		return false;
	l = bpf_task_storage_get(&lineages, task, 0, 0);
	if (l && l->exempt)
		return false;
	// From within the program: only what may write the program wrote it.
	if (program_of(from) == rule)
		return false;
	if (ident(from->d_inode, &src)) {
		m = bpf_map_lookup_elem(&made, &src);
		if (m) {
			key.hash = m->hash;
			key.rule = rule;
			key.pad = 0;
			if (bpf_map_lookup_elem(&allowed, &key))
				return false;
			exe = exe_file(task);
			if (m->exe.dev && exe && ident(exe->f_inode, &me) &&
			    me.ino == m->exe.ino && me.dev == m->exe.dev && is_self(rule))
				return false;
		}
	}
	tgid = task->tgid;
	f = bpf_map_lookup_elem(&foreign, &tgid);
	return refuse(from, rule, WANT_WRITE, op, ACCESS_MADE, l, f);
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
	if (check(file->f_path.dentry, file->f_mode & (WANT_READ | WANT_WRITE), OP_OPEN))
		return -EPERM;
	if (file->f_mode & WANT_WRITE)
		written(file->f_inode);
	return 0;
}

SEC("fentry/security_file_open")
int BPF_PROG(audit_file_open, struct file *file)
{
	check(file->f_path.dentry, file->f_mode & (WANT_READ | WANT_WRITE), OP_OPEN);
	if (file->f_mode & WANT_WRITE)
		written(file->f_inode);
	return 0;
}

SEC("lsm/inode_unlink")
int BPF_PROG(lsm_inode_unlink, struct inode *dir, struct dentry *dentry)
{
	return check(dentry, WANT_WRITE | WANT_PIN, OP_UNLINK) ? -EPERM : 0;
}

SEC("fentry/security_inode_unlink")
int BPF_PROG(audit_inode_unlink, struct inode *dir, struct dentry *dentry)
{
	check(dentry, WANT_WRITE | WANT_PIN, OP_UNLINK);
	return 0;
}

SEC("lsm/inode_rename")
int BPF_PROG(lsm_inode_rename, struct inode *old_dir, struct dentry *old_dentry,
	     struct inode *new_dir, struct dentry *new_dentry)
{
	if (check(old_dentry, WANT_WRITE | WANT_PIN, OP_RENAME))
		return -EPERM;
	if (check(new_dentry, WANT_WRITE | WANT_PIN, OP_RENAME))
		return -EPERM;
	if (put_in_place(old_dentry, new_dentry, OP_RENAME))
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
	check(old_dentry, WANT_WRITE | WANT_PIN, OP_RENAME);
	check(new_dentry, WANT_WRITE | WANT_PIN, OP_RENAME);
	put_in_place(old_dentry, new_dentry, OP_RENAME);
	handover(old_dentry, new_dentry);
	return 0;
}

SEC("lsm/inode_create")
int BPF_PROG(lsm_inode_create, struct inode *dir, struct dentry *dentry)
{
	return check(dentry, WANT_WRITE | WANT_PIN, OP_CREATE) ? -EPERM : 0;
}

SEC("fentry/security_inode_create")
int BPF_PROG(audit_inode_create, struct inode *dir, struct dentry *dentry)
{
	check(dentry, WANT_WRITE | WANT_PIN, OP_CREATE);
	return 0;
}

// The other ways that a name comes to be, or to be of something else, and
// that a file is changed without being opened.
#define STRUCTURAL(hook, op, ...)                                      \
	SEC("lsm/" #hook)                                              \
	int BPF_PROG(lsm_##hook, __VA_ARGS__)                          \
	{                                                              \
		return check(dentry, WANT_WRITE | WANT_PIN, op) ? -EPERM : 0; \
	}                                                              \
	SEC("fentry/security_" #hook)                                  \
	int BPF_PROG(audit_##hook, __VA_ARGS__)                        \
	{                                                              \
		check(dentry, WANT_WRITE | WANT_PIN, op);              \
		return 0;                                              \
	}

STRUCTURAL(inode_mkdir, OP_MKDIR, struct inode *dir, struct dentry *dentry)
STRUCTURAL(inode_rmdir, OP_RMDIR, struct inode *dir, struct dentry *dentry)
STRUCTURAL(inode_symlink, OP_SYMLINK, struct inode *dir, struct dentry *dentry)
STRUCTURAL(inode_mknod, OP_MKNOD, struct inode *dir, struct dentry *dentry)

// Another name for a guarded file would be a way around the directory that
// guards it, so it is made only by what could both read and write the file.
SEC("lsm/inode_link")
int BPF_PROG(lsm_inode_link, struct dentry *old_dentry, struct inode *dir, struct dentry *new_dentry)
{
	if (check(old_dentry, WANT_READ | WANT_WRITE, OP_LINK))
		return -EPERM;
	if (check(new_dentry, WANT_WRITE | WANT_PIN, OP_LINK))
		return -EPERM;
	return put_in_place(old_dentry, new_dentry, OP_LINK) ? -EPERM : 0;
}

SEC("fentry/security_inode_link")
int BPF_PROG(audit_inode_link, struct dentry *old_dentry, struct inode *dir, struct dentry *new_dentry)
{
	check(old_dentry, WANT_READ | WANT_WRITE, OP_LINK);
	check(new_dentry, WANT_WRITE | WANT_PIN, OP_LINK);
	put_in_place(old_dentry, new_dentry, OP_LINK);
	return 0;
}

// Its length, mode, owner and times.
SEC("lsm/inode_setattr")
int BPF_PROG(lsm_inode_setattr, void *idmap, struct dentry *dentry)
{
	if (check(dentry, WANT_WRITE, OP_CHANGE))
		return -EPERM;
	written(dentry->d_inode);
	return 0;
}

SEC("fentry/security_inode_setattr")
int BPF_PROG(audit_inode_setattr, void *idmap, struct dentry *dentry)
{
	check(dentry, WANT_WRITE, OP_CHANGE);
	written(dentry->d_inode);
	return 0;
}

// connects reports whether the current process must be refused the use of
// the socket at the other end. A socket that has a name in the filesystem is
// reached by it, and to reach it is to write to it, as it is to the kernel:
// whoever can write to it has what the program that listens there does for
// those who ask.
static __always_inline bool connects(struct sock *other)
{
	struct unix_sock *u;

	if (!other)
		return false;
	u = bpf_skc_to_unix_sock(other);
	if (!u)
		return false;
	return check(u->path.dentry, WANT_WRITE, OP_CONNECT);
}

SEC("lsm/unix_stream_connect")
int BPF_PROG(lsm_unix_stream_connect, struct sock *sock, struct sock *other)
{
	return connects(other) ? -EPERM : 0;
}

SEC("fentry/security_unix_stream_connect")
int BPF_PROG(audit_unix_stream_connect, struct sock *sock, struct sock *other)
{
	connects(other);
	return 0;
}

SEC("lsm/unix_may_send")
int BPF_PROG(lsm_unix_may_send, struct socket *sock, struct socket *other)
{
	return connects(other->sk) ? -EPERM : 0;
}

SEC("fentry/security_unix_may_send")
int BPF_PROG(audit_unix_may_send, struct socket *sock, struct socket *other)
{
	connects(other->sk);
	return 0;
}

// A file, directory or symbolic link that has just been made, by the current
// process: who made it is noted. It only takes note, so one program serves
// whether or not the kernel calls BPF security modules.
SEC("fentry/security_inode_init_security")
int BPF_PROG(on_made, struct inode *inode)
{
	note_made(inode);
	return 0;
}

// Code that a program maps. These only take note, so one set serves whether
// or not the kernel calls BPF security modules.

SEC("fentry/security_mmap_file")
int BPF_PROG(on_mmap, struct file *file, unsigned long prot)
{
	if (prot & PROT_EXEC)
		mapped(file);
	return 0;
}

SEC("fentry/security_file_mprotect")
int BPF_PROG(on_mprotect, struct vm_area_struct *vma, unsigned long reqprot, unsigned long prot)
{
	if (prot & PROT_EXEC)
		mapped(vma->vm_file);
	return 0;
}

// debug reports whether tracer must be refused as the debugger of target,
// which is also what it takes to read and write its memory and to take its
// open files. A process that began at a reset point, or that is exempt, is
// trusted for what it is and not for what started it, so nothing may reach
// into it but what it descends from: a debugger that was started from the
// same lineage, as one is from a shell.
static __always_inline bool debug(struct task_struct *tracer, struct task_struct *target, __u32 op)
{
	struct lineage *t, *by;
	struct debug_event *e;
	__u32 i, n;

	if (!tracer || !target || tracer->tgid == target->tgid)
		return false;
	t = bpf_task_storage_get(&lineages, target, 0, 0);
	if (!t || !(t->reset || t->exempt))
		return false;
	by = bpf_task_storage_get(&lineages, tracer, 0, 0);
	if (by) {
		if (by->exempt)
			return false;
		n = by->depth;
		if (by->reset == t->reset && n <= t->depth && t->depth <= MAX_CHAIN) {
			for (i = 0; i < MAX_CHAIN; i++) {
				if (i >= n)
					return false;
				if (by->chain[i].exe.ino != t->chain[i].exe.ino ||
				    by->chain[i].exe.dev != t->chain[i].exe.dev ||
				    by->chain[i].args != t->chain[i].args)
					break;
			}
			if (n == MAX_CHAIN && i == MAX_CHAIN)
				return false;
		}
	}
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return enforcing;
	e->type = EVENT_DEBUG;
	e->op = op;
	e->tracer = tracer->tgid;
	e->target = target->tgid;
	e->flags = enforcing ? ACCESS_DENIED : 0;
	e->pad = 0;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	bpf_ringbuf_submit(e, 0);
	return enforcing;
}

// A debugger that is let in is noted: the program is not what its lineage
// says from then on. The security module is called after the kernel's own
// checks and the other modules', so it is one that the kernel lets in.
SEC("lsm/ptrace_access_check")
int BPF_PROG(lsm_ptrace_access_check, struct task_struct *child, unsigned int mode)
{
	struct task_struct *tracer = bpf_get_current_task_btf();

	if (!(mode & PTRACE_MODE_ATTACH))
		return 0;
	if (debug(tracer, child, DEBUG_ATTACH))
		return -EPERM;
	debugged(child, tracer);
	return 0;
}

SEC("fentry/security_ptrace_access_check")
int BPF_PROG(audit_ptrace_access_check, struct task_struct *child, unsigned int mode)
{
	struct task_struct *tracer = bpf_get_current_task_btf();

	if (mode & PTRACE_MODE_ATTACH) {
		debug(tracer, child, DEBUG_ATTACH);
		debugged(child, tracer);
	}
	return 0;
}

SEC("lsm/ptrace_traceme")
int BPF_PROG(lsm_ptrace_traceme, struct task_struct *parent)
{
	struct task_struct *task = bpf_get_current_task_btf();

	if (debug(parent, task, DEBUG_TRACEME))
		return -EPERM;
	debugged(task, parent);
	return 0;
}

SEC("fentry/security_ptrace_traceme")
int BPF_PROG(audit_ptrace_traceme, struct task_struct *parent)
{
	struct task_struct *task = bpf_get_current_task_btf();

	debug(parent, task, DEBUG_TRACEME);
	debugged(task, parent);
	return 0;
}

extern void *bpf_cast_to_kern_ctx(void *ctx) __ksym;
extern int bpf_sock_addr_set_sun_path(struct bpf_sock_addr_kern *sa, const __u8 *sun_path, __u32 sun_path__sz) __ksym;

struct glob_state {
	struct glob_work *w;
	const struct socket_path *pattern;
};

// glob_step is one step of matching a path with a pattern, in which "*" is
// any run of characters but "/". It must match policy.MatchSocket in the
// daemon.
static long glob_step(__u64 i, void *data)
{
	struct glob_state *st = data;
	struct glob_work *w = st->w;
	char pc = st->pattern->path[w->p & (PATH_BUF - 1)];
	char tc = w->path[w->t & (PATH_BUF - 1)];

	if (!tc) {
		// The path has ended: so has the pattern, but for "*".
		if (pc == '*') {
			w->p++;
			return 0;
		}
		w->matched = !pc;
		return 1;
	}
	if (pc == '*') {
		w->star = 1;
		w->star_p = w->p;
		w->star_t = w->t;
		w->p++;
		return 0;
	}
	if (pc == tc) {
		w->p++;
		w->t++;
		return 0;
	}
	// The last "*" stands for one character more, if it can.
	if (w->star && w->path[w->star_t & (PATH_BUF - 1)] != '/') {
		w->star_t++;
		w->t = w->star_t;
		w->p = w->star_p + 1;
		return 0;
	}
	return 1;
}

static const char sandbox_suffix[8] = ".sandbox";

// desktop_on reports whether the policy names sockets of a desktop at all.
static __always_inline bool desktop_on(void)
{
	struct socket_path *first;
	__u32 zero = 0;

	first = bpf_map_lookup_elem(&desktop_patterns, &zero);
	return first && first->path[0];
}

// of_desktop reports whether the lineage of the current process is one of
// those that make up the desktop, or exempt. l and f are what it found.
static __always_inline bool of_desktop(struct task_struct *task, struct lineage **l, struct link **f)
{
	__u32 tgid = task->tgid;
	__u64 hash;

	*f = 0;
	*l = bpf_task_storage_get(&lineages, task, 0, 0);
	if (!*l)
		return false;
	if ((*l)->exempt)
		return true;
	*f = bpf_map_lookup_elem(&foreign, &tgid);
	hash = *f ? mix((*l)->hash, *f) : (*l)->hash;
	return bpf_map_lookup_elem(&desktop_allowed, &hash);
}

// ends_sandbox reports whether the path in w, of len characters, is of a
// socket for sandboxed clients.
static __always_inline bool ends_sandbox(struct glob_work *w, __u32 len)
{
	bool same = true;
	__u32 i;

	if (len < sizeof(sandbox_suffix))
		return false;
	for (i = 0; i < sizeof(sandbox_suffix); i++)
		if (w->path[(len - sizeof(sandbox_suffix) + i) & (PATH_BUF - 1)] != sandbox_suffix[i])
			same = false;
	return same;
}

// matches reports whether the path in w is one that the policy names.
static __always_inline bool matches(struct glob_work *w)
{
	struct glob_state st = { .w = w };
	__u32 i;

	for (i = 0; i < PATTERNS; i++) {
		__u32 k = i;

		st.pattern = bpf_map_lookup_elem(&desktop_patterns, &k);
		if (!st.pattern || !st.pattern->path[0])
			return false;
		w->p = 0;
		w->t = 0;
		w->star = 0;
		w->star_p = 0;
		w->star_t = 0;
		w->matched = 0;
		bpf_loop(PATH_BUF * PATH_BUF, glob_step, &st, 0);
		if (w->matched)
			return true;
	}
	return false;
}

// bound reads the path that the socket sk listens at into w, and returns its
// length: zero if it has none, or a name that is not a path.
static __always_inline __u32 bound(struct glob_work *w, struct sock *sk)
{
	struct unix_address *addr = 0;
	long n;

	__builtin_memset(w->path, 0, sizeof(w->path));
	if (bpf_probe_read_kernel(&addr, sizeof(addr), &((struct unix_sock *)sk)->addr) || !addr)
		return 0;
	n = bpf_probe_read_kernel_str(w->path, SUN_PATH, &addr->name[0].sun_path);
	return n > 1 ? n - 1 : 0;
}

static __always_inline void report_desktop(struct task_struct *task, __u32 op, struct lineage *l, struct link *f, const char *path)
{
	struct access_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	__u64 pid_tgid = bpf_get_current_pid_tgid();

	if (!e)
		return;
	e->type = EVENT_ACCESS;
	e->op = op;
	e->pid = pid_tgid >> 32;
	e->tid = (__u32)pid_tgid;
	e->uid = (__u32)bpf_get_current_uid_gid();
	e->rule = RULE_DESKTOP;
	e->want = 0;
	e->flags = enforcing ? ACCESS_DENIED : 0;
	__builtin_memset(&e->target, 0, sizeof(e->target));
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	if (path) {
		__builtin_memcpy(e->name, path, sizeof(e->name));
		e->name[sizeof(e->name) - 1] = 0;
	} else {
		e->name[0] = 0;
	}
	if (l) {
		__builtin_memcpy(&e->lineage, l, sizeof(e->lineage));
		if (f) {
			struct link link = *f;

			append(&e->lineage, &link);
		}
	} else {
		__builtin_memset(&e->lineage, 0, sizeof(e->lineage));
		e->flags |= ACCESS_UNTRACKED;
	}
	bpf_ringbuf_submit(e, 0);
}

// A connection to a socket of the desktop, by a process whose lineage the
// policy does not allow there, is made to the socket for sandboxed clients.
// This is how a compositor that knows nothing of lineages is made to treat a
// program by its lineage.
SEC("cgroup/connect_unix")
int desktop_connect(struct bpf_sock_addr *ctx)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct bpf_sock_addr_kern *sa;
	struct glob_work *w;
	struct lineage *l;
	struct link *f;
	int verdict = 1;
	__u32 i, len;
	long n;

	if (ctx->user_family != AF_UNIX || !desktop_on())
		return 1;
	if (of_desktop(task, &l, &f))
		return 1;
	w = bpf_task_storage_get(&glob_works, task, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!w)
		return 1;
	sa = bpf_cast_to_kern_ctx(ctx);
	__builtin_memset(w->path, 0, sizeof(w->path));
	// After the two bytes of the family. A name that is not a path
	// begins with a zero, and is read as the empty path.
	n = bpf_probe_read_kernel_str(w->path, SUN_PATH, (void *)sa->uaddr + 2);
	if (n <= 1)
		goto out;
	len = n - 1;
	// The socket for sandboxed clients itself is where it is sent.
	if (ends_sandbox(w, len) || !matches(w))
		goto out;

	report_desktop(task, OP_CONNECT, l, f, w->path);
	if (enforcing) {
		// A path too long to add to cannot be connected to at all.
		if (len + sizeof(sandbox_suffix) >= SUN_PATH) {
			verdict = 0;
			goto out;
		}
		for (i = 0; i < sizeof(sandbox_suffix); i++)
			w->path[(len + i) & (PATH_BUF - 1)] = sandbox_suffix[i];
		if (bpf_sock_addr_set_sun_path(sa, (const __u8 *)w->path, SUN_PATH))
			verdict = 0;
	}
out:
	bpf_task_storage_delete(&glob_works, task);
	return verdict;
}

// A socket that a program of the desktop listens on is for the desktop, as
// the one is that a panel makes for its applets to reach the compositor by.
// Not the socket for sandboxed clients, which is for everything else.
SEC("fentry/security_socket_listen")
int BPF_PROG(on_listen, struct socket *sock)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct sock *sk = sock->sk;
	struct glob_work *w;
	struct lineage *l;
	struct link *f;
	bool sandbox;
	__u32 *kind;

	if (!sk || sk->__sk_common.skc_family != AF_UNIX || !desktop_on())
		return 0;
	if (!of_desktop(task, &l, &f) || (l && l->exempt))
		return 0;
	w = bpf_task_storage_get(&glob_works, task, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!w)
		return 0;
	sandbox = ends_sandbox(w, bound(w, sk));
	bpf_task_storage_delete(&glob_works, task);
	if (sandbox)
		return 0;
	kind = bpf_sk_storage_get(&desktop_socks, sk, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (kind)
		*kind = SOCK_LISTENER;
	return 0;
}

// A connection to the compositor, or to a socket that is for the desktop,
// is marked as it is made, for desktop_use.
SEC("fentry/security_unix_stream_connect")
int BPF_PROG(on_unix_connect, struct sock *sock, struct sock *other)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct glob_work *w;
	__u32 *kind, len;
	bool is;

	if (!sock || !other || !desktop_on())
		return 0;
	kind = bpf_sk_storage_get(&desktop_socks, other, 0, 0);
	is = kind && *kind == SOCK_LISTENER;
	if (!is) {
		w = bpf_task_storage_get(&glob_works, task, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
		if (!w)
			return 0;
		len = bound(w, other);
		is = len && !ends_sandbox(w, len) && matches(w);
		bpf_task_storage_delete(&glob_works, task);
	}
	if (!is)
		return 0;
	kind = bpf_sk_storage_get(&desktop_socks, sock, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (kind)
		*kind = SOCK_CONNECTION;
	return 0;
}

// desktop_use reports whether the current process must be refused the use
// of sock: it is a connection of the desktop's, and the process is not of
// the desktop.
static __always_inline bool desktop_use(struct socket *sock)
{
	struct task_struct *task;
	struct sock *sk = sock->sk;
	struct lineage *l;
	struct link *f;
	__u32 *kind;

	if (!sk || sk->__sk_common.skc_family != AF_UNIX)
		return false;
	kind = bpf_sk_storage_get(&desktop_socks, sk, 0, 0);
	if (!kind || *kind != SOCK_CONNECTION)
		return false;
	task = bpf_get_current_task_btf();
	if (of_desktop(task, &l, &f))
		return false;
	report_desktop(task, OP_USE, l, f, 0);
	return enforcing;
}

SEC("lsm/socket_sendmsg")
int BPF_PROG(lsm_socket_sendmsg, struct socket *sock)
{
	return desktop_use(sock) ? -EPERM : 0;
}

SEC("fentry/security_socket_sendmsg")
int BPF_PROG(audit_socket_sendmsg, struct socket *sock)
{
	desktop_use(sock);
	return 0;
}

SEC("lsm/socket_recvmsg")
int BPF_PROG(lsm_socket_recvmsg, struct socket *sock)
{
	return desktop_use(sock) ? -EPERM : 0;
}

SEC("fentry/security_socket_recvmsg")
int BPF_PROG(audit_socket_recvmsg, struct socket *sock)
{
	desktop_use(sock);
	return 0;
}
