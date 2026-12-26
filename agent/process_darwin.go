package main

import "golang.org/x/sys/unix"

func observeLeader(pid int) {
	queue, err := unix.Kqueue()
	if err != nil {
		return
	}
	defer unix.Close(queue)
	var change unix.Kevent_t
	unix.SetKevent(&change, pid, unix.EVFILT_PROC, unix.EV_ADD|unix.EV_ONESHOT)
	change.Fflags = unix.NOTE_EXIT
	var event [1]unix.Kevent_t
	for {
		_, err = unix.Kevent(queue, []unix.Kevent_t{change}, event[:], nil)
		if err != unix.EINTR {
			return
		}
	}
}
