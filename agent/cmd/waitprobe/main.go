// Test executable with a cooperative Ctrl+Break handler.
package main

import (
	"fmt"
	"os"
	"os/signal"
	"time"
)

func main() {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt)
	fmt.Println("hello")
	fmt.Fprintln(os.Stderr, "stream")
	select {
	case <-signals:
		fmt.Println("stopped")
	case <-time.After(40 * time.Second):
		os.Exit(9)
	}
}
