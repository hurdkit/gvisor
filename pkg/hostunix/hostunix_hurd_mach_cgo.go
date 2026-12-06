// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build hurd

package hostunix

/*
#define _GNU_SOURCE 1
#include <mach.h>
#include <mach_error.h>
#include <mach/mach_traps.h>
#include <mach/thread_status.h>
#include <mach/vm_prot.h>
#include <hurd/io.h>
#include <hurd.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

static kern_return_t hu_task_create(mach_port_t parent, boolean_t inherit, mach_port_t *child) {
	return task_create(parent, inherit, child);
}
static kern_return_t hu_task_terminate(mach_port_t task) {
	return task_terminate(task);
}
static kern_return_t hu_task_resume(mach_port_t task) {
	return task_resume(task);
}
static kern_return_t hu_thread_create(mach_port_t task, mach_port_t *thread) {
	return thread_create(task, thread);
}
static kern_return_t hu_thread_suspend(mach_port_t thread) {
	return thread_suspend(thread);
}
static kern_return_t hu_thread_resume(mach_port_t thread) {
	return thread_resume(thread);
}
static kern_return_t hu_thread_terminate(mach_port_t thread) {
	return thread_terminate(thread);
}
static kern_return_t hu_thread_abort(mach_port_t thread) {
	return thread_abort(thread);
}
static kern_return_t hu_thread_get_state(mach_port_t thread, int flavor, void *state, mach_msg_type_number_t *count) {
	return thread_get_state(thread, flavor, (thread_state_t)state, count);
}
static kern_return_t hu_thread_set_state(mach_port_t thread, int flavor, const void *state, mach_msg_type_number_t count) {
	return thread_set_state(thread, flavor, (const thread_state_t)state, count);
}
static kern_return_t hu_task_set_special_port(mach_port_t task, int which, mach_port_t port) {
	return task_set_special_port(task, which, port);
}
static kern_return_t hu_thread_set_special_port(mach_port_t thread, int which, mach_port_t port) {
	return thread_set_special_port(thread, which, port);
}
static kern_return_t hu_task_get_special_port(mach_port_t task, int which, mach_port_t *port) {
	return task_get_special_port(task, which, port);
}
static kern_return_t hu_thread_get_special_port(mach_port_t thread, int which, mach_port_t *port) {
	return thread_get_special_port(thread, which, port);
}
static kern_return_t hu_mach_port_allocate(mach_port_t task, mach_port_right_t right, mach_port_t *name) {
	return mach_port_allocate(task, right, name);
}
static kern_return_t hu_mach_port_deallocate(mach_port_t task, mach_port_t name) {
	return mach_port_deallocate(task, name);
}
static kern_return_t hu_mach_port_insert_right(mach_port_t task, mach_port_t name, mach_port_t poly, mach_msg_type_name_t type) {
	return mach_port_insert_right(task, name, poly, type);
}
static kern_return_t hu_vm_allocate(mach_port_t task, vm_address_t *addr, vm_size_t size, boolean_t anywhere) {
	return vm_allocate(task, addr, size, anywhere);
}
static kern_return_t hu_vm_deallocate(mach_port_t task, vm_address_t addr, vm_size_t size) {
	return vm_deallocate(task, addr, size);
}
static kern_return_t hu_vm_map(mach_port_t task, vm_address_t *addr, vm_size_t size, vm_address_t mask,
                               boolean_t anywhere, mach_port_t object, vm_offset_t offset, boolean_t copy,
                               vm_prot_t cur_prot, vm_prot_t max_prot, vm_inherit_t inherit) {
	return vm_map(task, addr, size, mask, anywhere, object, offset, copy, cur_prot, max_prot, inherit);
}
static kern_return_t hu_vm_protect(mach_port_t task, vm_address_t addr, vm_size_t size, boolean_t set_max, vm_prot_t prot) {
	return vm_protect(task, addr, size, set_max, prot);
}
static kern_return_t hu_vm_read(mach_port_t task, vm_address_t addr, vm_size_t size, vm_offset_t *data, mach_msg_type_number_t *count) {
	return vm_read(task, addr, size, data, count);
}
static kern_return_t hu_vm_write(mach_port_t task, vm_address_t addr, vm_offset_t data, mach_msg_type_number_t size) {
	return vm_write(task, addr, data, size);
}
static kern_return_t hu_vm_copy(mach_port_t src, vm_address_t src_addr, vm_size_t size, vm_address_t dst_addr) {
	return vm_copy(src, src_addr, size, dst_addr);
}
static kern_return_t hu_io_map(mach_port_t file_port, mach_port_t *rd, mach_port_t *wt) {
	return io_map(file_port, rd, wt);
}
static mach_port_t hu_getdport(int fd) {
	return getdport(fd);
}
static mach_port_t hu_mach_task_self(void) {
	return mach_task_self();
}
static mach_msg_return_t hu_mach_msg(mach_msg_header_t *msg, mach_msg_option_t options,
                                     mach_msg_size_t send_size, mach_msg_size_t recv_size,
                                     mach_port_t recv_port, mach_msg_timeout_t timeout,
                                     mach_port_t wakeup_port) {
	return mach_msg(msg, options, send_size, recv_size, recv_port, timeout, wakeup_port);
}
static size_t hu_mach_msg_header_size(void) {
	return sizeof(mach_msg_header_t);
}
*/
import "C"

import (
	"unsafe"
)

// krErr maps a Mach kern_return_t to error (0 == nil).
func krErr(kr C.int) error {
	if kr == 0 {
		return nil
	}
	return MachError(kr)
}

// MachError is a Mach kern_return_t.
type MachError int

func (e MachError) Error() string {
	return machErrorString(int(e))
}

func machTaskSelf() MachPort {
	return MachPort(C.hu_mach_task_self())
}

func machErrorString(kr int) string {
	s := C.mach_error_string(C.kern_return_t(kr))
	if s == nil {
		return "unknown Mach error"
	}
	return C.GoString(s)
}

// MachTaskCreate creates a new task. inheritMemory copies the
// parent's address space (COW) when true.
func MachTaskCreate(inheritMemory bool) (MachPort, error) {
	var child C.mach_port_t
	b := C.int(0)
	if inheritMemory {
		b = 1
	}
	if err := krErr(C.hu_task_create(C.mach_port_t(MachTaskSelf()), C.boolean_t(b), &child)); err != nil {
		return MachPortNull, err
	}
	return MachPort(child), nil
}

// MachTaskTerminate terminates the task.
func MachTaskTerminate(task MachPort) error {
	return krErr(C.hu_task_terminate(C.mach_port_t(task)))
}

// MachTaskResume resumes a suspended task.
func MachTaskResume(task MachPort) error {
	return krErr(C.hu_task_resume(C.mach_port_t(task)))
}

// MachTaskSetExceptionPort installs port as the task's
// exception special port.
func MachTaskSetExceptionPort(task, port MachPort) error {
	return krErr(C.hu_task_set_special_port(C.mach_port_t(task), C.int(MachTaskExceptionPort), C.mach_port_t(port)))
}

// MachTaskSetSpecialPort installs port for the given special
// port selector.
func MachTaskSetSpecialPort(task MachPort, which int, port MachPort) error {
	return krErr(C.hu_task_set_special_port(C.mach_port_t(task), C.int(which), C.mach_port_t(port)))
}

// MachTaskGetSpecialPort reads the given special port.
func MachTaskGetSpecialPort(task MachPort, which int) (MachPort, error) {
	var port C.mach_port_t
	if err := krErr(C.hu_task_get_special_port(C.mach_port_t(task), C.int(which), &port)); err != nil {
		return MachPortNull, err
	}
	return MachPort(port), nil
}

// MachThreadCreate creates a suspended thread in task.
func MachThreadCreate(task MachPort) (MachPort, error) {
	var thread C.mach_port_t
	if err := krErr(C.hu_thread_create(C.mach_port_t(task), &thread)); err != nil {
		return MachPortNull, err
	}
	return MachPort(thread), nil
}

// MachThreadSuspend suspends the thread.
func MachThreadSuspend(thread MachPort) error {
	return krErr(C.hu_thread_suspend(C.mach_port_t(thread)))
}

// MachThreadResume resumes the thread.
func MachThreadResume(thread MachPort) error {
	return krErr(C.hu_thread_resume(C.mach_port_t(thread)))
}

// MachThreadTerminate terminates the thread.
func MachThreadTerminate(thread MachPort) error {
	return krErr(C.hu_thread_terminate(C.mach_port_t(thread)))
}

// MachThreadAbort aborts the thread back to its last suspend.
func MachThreadAbort(thread MachPort) error {
	return krErr(C.hu_thread_abort(C.mach_port_t(thread)))
}

// MachThreadSetExceptionPort installs port as the thread's
// exception special port.
func MachThreadSetExceptionPort(thread, port MachPort) error {
	return krErr(C.hu_thread_set_special_port(C.mach_port_t(thread), C.int(MachThreadExceptionPort), C.mach_port_t(port)))
}

// MachThreadGetState reads thread state flavor into state
// (count in thread-state words, updated to actual on return).
func MachThreadGetState(thread MachPort, flavor int, state unsafe.Pointer, count *uint32) error {
	c := C.mach_msg_type_number_t(*count)
	if err := krErr(C.hu_thread_get_state(C.mach_port_t(thread), C.int(flavor), state, &c)); err != nil {
		return err
	}
	*count = uint32(c)
	return nil
}

// MachThreadSetState writes thread state flavor from state.
func MachThreadSetState(thread MachPort, flavor int, state unsafe.Pointer, count uint32) error {
	return krErr(C.hu_thread_set_state(C.mach_port_t(thread), C.int(flavor), state, C.mach_msg_type_number_t(count)))
}

// MachPortAllocate allocates a right of the given type in task.
func MachPortAllocate(task MachPort, right int) (MachPort, error) {
	var name C.mach_port_t
	if err := krErr(C.hu_mach_port_allocate(C.mach_port_t(task), C.mach_port_right_t(right), &name)); err != nil {
		return MachPortNull, err
	}
	return MachPort(name), nil
}

// MachPortDeallocate releases one send/receive right.
func MachPortDeallocate(task, name MachPort) error {
	return krErr(C.hu_mach_port_deallocate(C.mach_port_t(task), C.mach_port_t(name)))
}

// MachPortInsertRight inserts right type for poly into task
// under name.
func MachPortInsertRight(task, name, poly MachPort, typ int) error {
	return krErr(C.hu_mach_port_insert_right(C.mach_port_t(task), C.mach_port_t(name), C.mach_port_t(poly), C.mach_msg_type_name_t(typ)))
}

// MachVMAllocate allocates size bytes in task. With
// anywhere=false, addr must be the exact desired address; with
// anywhere=true the kernel picks. Returns the chosen address.
func MachVMAllocate(task MachPort, addr uint64, size uint64, anywhere bool) (uint64, error) {
	a := C.vm_address_t(addr)
	b := C.boolean_t(0)
	if anywhere {
		b = 1
	}
	if err := krErr(C.hu_vm_allocate(C.mach_port_t(task), &a, C.vm_size_t(size), b)); err != nil {
		return 0, err
	}
	return uint64(a), nil
}

// MachVMDeallocate deallocates a region.
func MachVMDeallocate(task MachPort, addr uint64, size uint64) error {
	return krErr(C.hu_vm_deallocate(C.mach_port_t(task), C.vm_address_t(addr), C.vm_size_t(size)))
}

// MachVMMap maps memory_object at offset into task. Returns
// the chosen address.
func MachVMMap(task MachPort, addr uint64, size uint64, mask uint64, anywhere bool,
	object MachPort, offset uint64, copy bool, curProt, maxProt, inherit int) (uint64, error) {
	a := C.vm_address_t(addr)
	anyB := C.boolean_t(0)
	if anywhere {
		anyB = 1
	}
	copyB := C.boolean_t(0)
	if copy {
		copyB = 1
	}
	if err := krErr(C.hu_vm_map(C.mach_port_t(task), &a, C.vm_size_t(size), C.vm_address_t(mask), anyB,
		C.mach_port_t(object), C.vm_offset_t(offset), copyB,
		C.vm_prot_t(curProt), C.vm_prot_t(maxProt), C.vm_inherit_t(inherit))); err != nil {
		return 0, err
	}
	return uint64(a), nil
}

// MachVMProtect changes protection of a region.
func MachVMProtect(task MachPort, addr uint64, size uint64, prot int) error {
	return krErr(C.hu_vm_protect(C.mach_port_t(task), C.vm_address_t(addr), C.vm_size_t(size), C.boolean_t(0), C.vm_prot_t(prot)))
}

// MachVMRead reads size bytes at addr in task. The copy buffer
// is allocated by the kernel in the caller's space (Mach
// pointer_t semantics); callers must MachVMDeallocate it via
// MachVMDeallocate(MachTaskSelf(),...) after use.
func MachVMRead(task MachPort, addr uint64, size uint64) ([]byte, error) {
	var data C.vm_offset_t
	var count C.mach_msg_type_number_t
	if err := krErr(C.hu_vm_read(C.mach_port_t(task), C.vm_address_t(addr), C.vm_size_t(size), &data, &count)); err != nil {
		return nil, err
	}
	out := unsafe.Slice((*byte)(unsafe.Pointer(uintptr(data))), int(count))
	cp := make([]byte, len(out))
	copy(cp, out)
	_ = krErr(C.hu_vm_deallocate(C.mach_port_t(MachTaskSelf()), C.vm_address_t(data), C.vm_size_t(count)))
	return cp, nil
}

// MachVMWrite writes data at addr in task. Note: cross-task
// writes to anonymous objects fail EINVAL on GNU Mach (U3b);
// file-backed mappings are the reliable loading path.
func MachVMWrite(task MachPort, addr uint64, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	return krErr(C.hu_vm_write(C.mach_port_t(task), C.vm_address_t(addr), C.vm_offset_t(uintptr(unsafe.Pointer(&data[0]))), C.mach_msg_type_number_t(len(data))))
}

// MachIOGetdport returns the Mach port underlying an open fd.
func MachIOGetdport(fd int) (MachPort, error) {
	p := C.hu_getdport(C.int(fd))
	if p == 0 {
		return MachPortNull, MachError(-1)
	}
	return MachPort(p), nil
}

// MachIOmap converts a file port to read/write memory objects.
func MachIOmap(filePort MachPort) (rd, wt MachPort, err error) {
	var r, w C.mach_port_t
	if e := krErr(C.hu_io_map(C.mach_port_t(filePort), &r, &w)); e != nil {
		return MachPortNull, MachPortNull, e
	}
	return MachPort(r), MachPort(w), nil
}

// MachMsgSizeOfHeader returns sizeof(mach_msg_header_t).
func MachMsgSizeOfHeader() int {
	return int(C.hu_mach_msg_header_size())
}

func machMsgSendReceive(msg []byte, options uint32, timeout uint32, recvSize uint32, recvPort MachPort) error {
	kr := C.hu_mach_msg((*C.mach_msg_header_t)(unsafe.Pointer(&msg[0])),
		C.mach_msg_option_t(options), C.mach_msg_size_t(len(msg)), C.mach_msg_size_t(recvSize),
		C.mach_port_t(recvPort), C.mach_msg_timeout_t(timeout), C.mach_port_t(MachPortNull))
	return krErr(C.int(kr))
}

func machMsgReceive(msg []byte, rcvPort MachPort, options uint32, timeout uint32) (int, error) {
	hdr := (*C.mach_msg_header_t)(unsafe.Pointer(&msg[0]))
	kr := C.hu_mach_msg(hdr, C.mach_msg_option_t(options), 0, C.mach_msg_size_t(len(msg)),
		C.mach_port_t(rcvPort), C.mach_msg_timeout_t(timeout), C.mach_port_t(MachPortNull))
	if err := krErr(C.int(kr)); err != nil {
		return 0, err
	}
	return int(hdr.msgh_size), nil
}
