# firewall.gd

A firewall for files: access is decided by the lineage of the process that
asks, the executables that were exec'd on the way from init to it.

    go build ./cmd/firewall

    ./firewall doctor
    ./firewall check -policy policy.json
    sudo ./firewall run -policy policy.json [-enforce]

    go generate ./...              # after changing bpf/firewall.bpf.c, needs clang

## License

AGPL-3.0 (see `License`). `bpf/firewall.bpf.c` is also under GPL-2.0-only,
at your choice, as the kernel requires of what is loaded into it.
`bpf/headers` is libbpf's, under the license in that directory.
