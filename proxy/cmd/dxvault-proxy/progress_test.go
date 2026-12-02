package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"
)

func TestJobControllerPauseResumeCancel(t *testing.T) {
	ctrl := newJobController(context.Background())
	defer ctrl.cancel()

	data := bytes.Repeat([]byte("A"), 128*1024)
	r := newControlledProgressReader(bytes.NewReader(data), ctrl, 0, "Hard disk 1", 0, int64(len(data)))

	// Pause, verify Read blocks until Resume.
	ctrl.setPaused(true)
	readDone := make(chan int, 1)
	go func() {
		buf := make([]byte, 1024)
		n, _ := r.Read(buf)
		readDone <- n
	}()

	select {
	case <-readDone:
		t.Fatal("Read should block while paused")
	case <-time.After(40 * time.Millisecond):
	}

	ctrl.setPaused(false)
	select {
	case n := <-readDone:
		if n != 1024 {
			t.Fatalf("expected 1024 bytes after resume, got %d", n)
		}
	case <-time.After(time.Second):
		t.Fatal("Read did not resume")
	}

	// Cancel must unblock and return context.Canceled.
	ctrl.setPaused(true)
	errCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 1024)
		_, err := r.Read(buf)
		errCh <- err
	}()
	time.Sleep(20 * time.Millisecond)
	ctrl.setPaused(false)
	ctrl.cancel()

	err := <-errCh
	if !errors.Is(err, context.Canceled) && err != io.EOF {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}
