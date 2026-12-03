//go:build linux && cgo && vddk

package vddk

/*
#cgo CFLAGS: -I/usr/include/vmware-vix-disklib
#cgo LDFLAGS: -lvixDiskLib -ldl
#include <stdlib.h>
#include <stdint.h>
#include "vixDiskLib.h"

static VixError dx_init(const char* libDir) {
    return VixDiskLib_InitEx(6, 5, NULL, NULL, NULL, libDir, NULL);
}
*/
import "C"

import (
	"context"
	"fmt"
	"io"
	"sync"
	"unsafe"
)

const sectorSize = 512

var (
	initOnce sync.Once
	initErr  error
)

// Available reports whether VDDK native transport is compiled and ready.
func Available() bool {
	return true
}

// SupportedTransports returns the VDDK transport modes enabled on this Linux proxy.
func SupportedTransports() []string {
	return []string{"vddk-san", "vddk-hotadd", "vddk-nbdssl", "vddk-nbd"}
}

type cgoDisk struct {
	conn      C.VixDiskLibConnection
	handle    C.VixDiskLibHandle
	transport string
}

// Open connects to ESXi/vCenter via VDDK and opens the specified snapshot VMDK read-only.
func Open(_ context.Context, cfg Config) (DiskReader, error) {
	initOnce.Do(func() {
		libDir := cfg.LibDir
		if libDir == "" {
			libDir = DefaultLibDir()
		}
		var cLib *C.char
		if libDir != "" {
			cLib = C.CString(libDir)
			defer C.free(unsafe.Pointer(cLib))
		}
		if verr := C.dx_init(cLib); verr != C.VIX_OK {
			initErr = fmt.Errorf("VixDiskLib_InitEx failed: code=%d", verr)
		}
	})
	if initErr != nil {
		return nil, initErr
	}

	cHost := C.CString(cfg.Endpoint)
	cUser := C.CString(cfg.Username)
	cPass := C.CString(cfg.Password)
	cThumb := C.CString(cfg.Thumbprint)
	cVM := C.CString("moref=" + cfg.VMMoRef)
	cSnap := C.CString(cfg.SnapshotMoRef)
	cMode := C.CString(ResolveTransportChain(cfg.TransportMode))
	cDisk := C.CString(cfg.DiskVMDKPath)
	defer func() {
		C.free(unsafe.Pointer(cHost))
		C.free(unsafe.Pointer(cUser))
		C.free(unsafe.Pointer(cPass))
		C.free(unsafe.Pointer(cThumb))
		C.free(unsafe.Pointer(cVM))
		C.free(unsafe.Pointer(cSnap))
		C.free(unsafe.Pointer(cMode))
		C.free(unsafe.Pointer(cDisk))
	}()

	var cnxParams C.VixDiskLibConnectParams
	C.VixDiskLib_AllocateConnectParams(&cnxParams)
	cnxParams.serverName = cHost
	cnxParams.credType = C.VIXDISKLIB_CRED_UID
	cnxParams.creds.uid.userName = cUser
	cnxParams.creds.uid.password = cPass
	cnxParams.thumbPrint = cThumb
	cnxParams.vmxSpec = cVM

	var conn C.VixDiskLibConnection
	if verr := C.VixDiskLib_ConnectEx(&cnxParams, C.TRUE, cSnap, cMode, &conn); verr != C.VIX_OK {
		return nil, fmt.Errorf("VixDiskLib_ConnectEx failed: code=%d", verr)
	}

	var handle C.VixDiskLibHandle
	if verr := C.VixDiskLib_Open(conn, cDisk, C.VIXDISKLIB_FLAG_OPEN_READ_ONLY, &handle); verr != C.VIX_OK {
		C.VixDiskLib_Disconnect(conn)
		return nil, fmt.Errorf("VixDiskLib_Open(%s) failed: code=%d", cfg.DiskVMDKPath, verr)
	}

	activeMode := ResolveTransportChain(cfg.TransportMode)
	if cActive := C.VixDiskLib_GetTransportMode(handle); cActive != nil {
		if s := C.GoString(cActive); s != "" {
			activeMode = s
		}
	}

	return &cgoDisk{conn: conn, handle: handle, transport: activeMode}, nil
}

func (d *cgoDisk) ActiveTransport() string { return d.transport }

func (d *cgoDisk) OpenRange(ctx context.Context, offset, length int64) (io.ReadCloser, error) {
	return &vddkRangeReader{
		ctx:    ctx,
		handle: d.handle,
		offset: offset,
		rem:    length,
	}, nil
}

func (d *cgoDisk) Close() error {
	if d.handle != nil {
		C.VixDiskLib_Close(d.handle)
		d.handle = nil
	}
	if d.conn != nil {
		C.VixDiskLib_Disconnect(d.conn)
		d.conn = nil
	}
	return nil
}

type vddkRangeReader struct {
	ctx    context.Context
	handle C.VixDiskLibHandle
	offset int64
	rem    int64
}

func (r *vddkRangeReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	if r.rem <= 0 {
		return 0, io.EOF
	}
	toRead := min(int64(len(p)), r.rem)
	// Align down to whole 512-byte sectors for VixDiskLib_Read.
	sectors := toRead / sectorSize
	if sectors == 0 {
		sectors = 1
	}
	startSector := C.VixDiskLibSectorType(r.offset / sectorSize)
	tmp := make([]byte, sectors*sectorSize)
	if verr := C.VixDiskLib_Read(r.handle, startSector, C.VixDiskLibSectorType(sectors), (*C.uint8)(unsafe.Pointer(&tmp[0]))); verr != C.VIX_OK {
		return 0, fmt.Errorf("VixDiskLib_Read(sector=%d) failed: code=%d", startSector, verr)
	}

	n := copy(p, tmp[:min(toRead, int64(len(tmp)))])
	r.offset += int64(n)
	r.rem -= int64(n)
	return n, nil
}

func (r *vddkRangeReader) Close() error { return nil }
