package guard

//go:generate go tool bpf2go -cc clang -cflags "-O2 -g -Wall -Werror -I../../bpf/headers" -target bpfel -type lineage -type link -type exe_id -type rule -type allow_key -type exec_event -type access_event -type env_event -type foreign_event -type debug_event -type socket_path -type name_key bpf ../../bpf/firewall.bpf.c
