// Package sandbox has a Wayland compositor treat some of its clients as it
// does programs in a sandbox, without the compositor being changed: it makes
// a socket and registers it with the compositor as one that sandboxed
// clients connect to, by the security-context protocol that Flatpak uses.
// What connects there gets a window and no more: the compositor does not let
// it see the screen, type as a keyboard or draw over other windows.
//
// The daemon sees to it that only the programs of the desktop connect to the
// compositor's own socket, and that every other program is connected here.
package sandbox

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"

	"firewall.gd/internal/policy"
)

// Engine is the name by which the compositor knows the sandbox.
const Engine = "gd.firewall"

const manager = "wp_security_context_manager_v1"

// Socket returns the path of the socket of the compositor that display
// names, as WAYLAND_DISPLAY does: a path, or a name in XDG_RUNTIME_DIR.
func Socket(display string) (string, error) {
	if display == "" {
		return "", errors.New("no compositor: WAYLAND_DISPLAY is not set")
	}
	if filepath.IsAbs(display) {
		return display, nil
	}
	dir := os.Getenv("XDG_RUNTIME_DIR")
	if dir == "" {
		return "", errors.New("XDG_RUNTIME_DIR is not set")
	}
	return filepath.Join(dir, display), nil
}

// Run makes the socket for the sandboxed clients of the compositor that
// listens at path, and keeps it until ctx is done. ready is called once the
// compositor has taken the socket, with its path.
func Run(ctx context.Context, path string, ready func(sandbox string)) error {
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return err
	}
	defer conn.Close()
	w := &wire{conn: conn, next: 2}

	// What the compositor offers this client.
	registry := w.id()
	w.send(1, 1, nil, u32(registry)) // wl_display.get_registry
	name, version := uint32(0), uint32(0)
	err = w.roundtrip(func(object uint32, opcode uint16, args []byte) {
		if object != registry || opcode != 0 || len(args) < 8 { // wl_registry.global
			return
		}
		iface, rest := str(args[4:])
		if iface == manager && len(rest) >= 4 {
			name, version = binary.NativeEndian.Uint32(args), binary.NativeEndian.Uint32(rest)
		}
	})
	if err != nil {
		return err
	}
	if version == 0 {
		return fmt.Errorf("the compositor at %s has no %s for this client: it does not have the protocol, or takes this client to be in a sandbox itself", path, manager)
	}

	sandbox := path + policy.SandboxSuffix
	os.Remove(sandbox)
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: sandbox, Net: "unix"})
	if err != nil {
		return err
	}
	listener.SetUnlinkOnClose(false)
	defer os.Remove(sandbox)
	file, err := listener.File()
	listener.Close()
	if err != nil {
		return err
	}
	defer file.Close()
	// The compositor listens for as long as the other end of this is open,
	// which is for as long as this process runs.
	var pipe [2]int
	if err := unix.Pipe2(pipe[:], unix.O_CLOEXEC); err != nil {
		return err
	}
	defer unix.Close(pipe[1])

	mgr, sc := w.id(), w.id()
	w.send(registry, 0, nil, u32(name), text(manager), u32(1), u32(mgr)) // wl_registry.bind
	w.send(mgr, 1, []int{int(file.Fd()), pipe[0]}, u32(sc))              // create_listener
	unix.Close(pipe[0])
	w.send(sc, 1, nil, text(Engine))                    // set_sandbox_engine
	w.send(sc, 2, nil, text("untrusted"))               // set_app_id
	w.send(sc, 3, nil, text(strconv.Itoa(os.Getpid()))) // set_instance_id
	w.send(sc, 4, nil)                                  // commit
	if err := w.roundtrip(nil); err != nil {
		return err
	}
	if ready != nil {
		ready(sandbox)
	}

	// Until the compositor goes, or this is told to stop.
	gone := make(chan error, 1)
	go func() {
		for {
			if _, _, _, err := w.read(); err != nil {
				gone <- err
				return
			}
		}
	}()
	select {
	case <-ctx.Done():
		return nil
	case err := <-gone:
		return fmt.Errorf("the compositor is gone: %w", err)
	}
}

// wire speaks the Wayland protocol: messages of an object, a length and an
// opcode, and arguments of 32 bits each.
type wire struct {
	conn *net.UnixConn
	next uint32
	err  error
}

func (w *wire) id() uint32 {
	w.next++
	return w.next - 1
}

func u32(v uint32) []byte { return binary.NativeEndian.AppendUint32(nil, v) }

// text is a string as an argument: its length with the zero that ends it,
// and its bytes with zeros to a multiple of four.
func text(s string) []byte {
	b := append(u32(uint32(len(s)+1)), s...)
	return append(b, make([]byte, 4-len(s)%4)...)
}

// str reads a string argument, and returns what follows it.
func str(b []byte) (string, []byte) {
	if len(b) < 4 {
		return "", nil
	}
	n := int(binary.NativeEndian.Uint32(b))
	padded := (n + 3) &^ 3
	if n == 0 || len(b) < 4+padded {
		return "", nil
	}
	return string(b[4 : 4+n-1]), b[4+padded:]
}

func (w *wire) send(object uint32, opcode uint16, fds []int, args ...[]byte) {
	if w.err != nil {
		return
	}
	msg := make([]byte, 8)
	for _, a := range args {
		msg = append(msg, a...)
	}
	binary.NativeEndian.PutUint32(msg, object)
	binary.NativeEndian.PutUint32(msg[4:], uint32(len(msg))<<16|uint32(opcode))
	var oob []byte
	if len(fds) > 0 {
		oob = unix.UnixRights(fds...)
	}
	_, _, w.err = w.conn.WriteMsgUnix(msg, oob, nil)
}

func (w *wire) read() (object uint32, opcode uint16, args []byte, err error) {
	var head [8]byte
	if _, err := readFull(w.conn, head[:]); err != nil {
		return 0, 0, nil, err
	}
	object = binary.NativeEndian.Uint32(head[:])
	word := binary.NativeEndian.Uint32(head[4:])
	size := int(word >> 16)
	if size < 8 {
		return 0, 0, nil, errors.New("a message shorter than its header")
	}
	args = make([]byte, size-8)
	if _, err := readFull(w.conn, args); err != nil {
		return 0, 0, nil, err
	}
	return object, uint16(word), args, nil
}

func readFull(conn *net.UnixConn, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		m, err := conn.Read(b[n:])
		if err != nil {
			return n, err
		}
		n += m
	}
	return n, nil
}

// roundtrip waits until the compositor has handled what was sent, and gives
// event the events that it sends meanwhile. An error that the compositor
// reports is returned.
func (w *wire) roundtrip(event func(object uint32, opcode uint16, args []byte)) error {
	done := w.id()
	w.send(1, 0, nil, u32(done)) // wl_display.sync
	if w.err != nil {
		return w.err
	}
	for {
		object, opcode, args, err := w.read()
		if err != nil {
			return err
		}
		switch {
		case object == 1 && opcode == 0: // wl_display.error
			message := ""
			if len(args) >= 8 {
				message, _ = str(args[8:])
			}
			return fmt.Errorf("the compositor refused: %s", message)
		case object == done:
			return nil
		case event != nil:
			event(object, opcode, args)
		}
	}
}
