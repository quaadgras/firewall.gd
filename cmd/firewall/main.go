// Command firewall guards files by the lineage of the process that asks for
// them.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"firewall.gd/internal/doctor"
	"firewall.gd/internal/guard"
	"firewall.gd/internal/policy"
)

const defaultPolicy = "/etc/firewall.gd/policy.json"

func usage() {
	fmt.Fprint(os.Stderr, `usage: firewall <command> [flags]

  run     guard the files in the policy (as root)
  check   read a policy and say what does not hold on this system
  doctor  look for ways around the guard on this system

Run "firewall <command> -h" for a command's flags.
`)
	os.Exit(2)
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "run":
		err = run(os.Args[2:])
	case "check":
		err = check(os.Args[2:])
	case "doctor":
		if doctor.Print(os.Stdout, doctor.Run()) == doctor.Fail {
			os.Exit(1)
		}
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "firewall:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	flags := flag.NewFlagSet("run", flag.ExitOnError)
	path := flags.String("policy", defaultPolicy, "policy `file`")
	enforce := flags.Bool("enforce", false, "refuse what the policy does not allow, instead of reporting it")
	flags.Parse(args)
	if os.Geteuid() != 0 {
		return errors.New("run needs root, to load programs into the kernel")
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return guard.Run(ctx, guard.Options{
		PolicyPath: *path,
		Enforce:    *enforce,
		Log:        slog.New(slog.NewJSONHandler(os.Stdout, nil)),
	})
}

func check(args []string) error {
	flags := flag.NewFlagSet("check", flag.ExitOnError)
	path := flags.String("policy", defaultPolicy, "policy `file`")
	flags.Parse(args)

	p, err := policy.Load(*path)
	if err != nil {
		return err
	}
	c := p.Compile(0, 0, policy.FileIdentity)
	for _, w := range c.Warnings {
		fmt.Println("warning:", w)
	}
	fmt.Printf("%d rules guard %d files and directories, and allow %d lineages\n", len(p.Rules), len(c.Protected), len(c.Allowed))
	if len(c.Exempt) > 0 {
		fmt.Printf("%d lineages are exempt from every rule\n", len(c.Exempt))
	}
	if len(c.Counted) > 0 {
		fmt.Printf("arguments are counted for %d executables\n", len(c.Counted))
	}
	return nil
}
