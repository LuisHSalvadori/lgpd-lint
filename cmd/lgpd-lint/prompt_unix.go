//go:build !windows

package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
)

func findTrustedStty() (string, error) {
	for _, p := range []string{"/bin/stty", "/usr/bin/stty"} {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p, nil
		}
	}
	return "", fmt.Errorf("stty não encontrado em /bin/stty ou /usr/bin/stty")
}

func readHiddenPassphrase(prompt string, stderr io.Writer) (string, error) {
	sttyPath, err := findTrustedStty()
	if err != nil {
		return "", err
	}

	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", fmt.Errorf("terminal interativo não disponível (%v)", err)
	}
	defer tty.Close()

	restore := func() {
		enableEcho := exec.Command(sttyPath, "echo")
		enableEcho.Stdin = tty
		_ = enableEcho.Run()
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	doneCh := make(chan struct{})
	go func() {
		select {
		case <-sigCh:
			restore()
			fmt.Fprintln(stderr)
			os.Exit(130)
		case <-doneCh:
		}
	}()
	defer func() {
		signal.Stop(sigCh)
		close(doneCh)
	}()

	fmt.Fprint(stderr, prompt)

	disableEcho := exec.Command(sttyPath, "-echo")
	disableEcho.Stdin = tty
	if err := disableEcho.Run(); err != nil {
		return "", fmt.Errorf("não foi possível ocultar entrada no terminal: %w", err)
	}
	defer func() {
		restore()
		fmt.Fprintln(stderr)
	}()

	reader := bufio.NewReader(tty)
	line, readErr := reader.ReadString('\n')
	if readErr != nil && readErr != io.EOF {
		return "", readErr
	}
	return strings.TrimRight(line, "\r\n"), nil
}
