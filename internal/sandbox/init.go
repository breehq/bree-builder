package sandbox

import (
	"os"
	"os/signal"

	"golang.org/x/sys/unix"
)

// Init is the first process of a step container: it reaps every process the
// container orphans and exits on SIGTERM or SIGINT. It never returns.
func Init() {
	sigs := make(chan os.Signal, 8)
	signal.Notify(sigs, unix.SIGCHLD, unix.SIGTERM, unix.SIGINT)
	for {
		reap()
		switch <-sigs {
		case unix.SIGTERM, unix.SIGINT:
			reap()
			os.Exit(0)
		}
	}
}

func reap() {
	for {
		var ws unix.WaitStatus
		pid, err := unix.Wait4(-1, &ws, unix.WNOHANG, nil)
		if pid <= 0 || err != nil {
			return
		}
	}
}
