package prompt

import (
	"fmt"
	"os/exec"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const createSuspended = 0x00000004

var procNtResumeProcess = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtResumeProcess")

// jobTree is the job object that holds the dialog's process and everything it
// starts, so the end of the context can end them all (the counterpart of the
// process group on POSIX, and the pattern of internal/runner/tree_windows.go).
// cmd.Cancel runs on another goroutine than the one that creates the job, so
// the handle is guarded.
type jobTree struct {
	mu  sync.Mutex
	job windows.Handle // 0 until the process joined the job, and again once released
}

// kill ends the job, or only the process when there is no job (assigning it
// failed): the dialog is never refused for lack of one.
func (t *jobTree) kill(cmd *exec.Cmd) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.job != 0 {
		if err := windows.TerminateJobObject(t.job, 1); err == nil {
			return nil
		}
	}
	if cmd.Process == nil {
		return nil
	}
	return cmd.Process.Kill()
}

// The two steps after the start are variables so a test can make either one
// fail.
var (
	createJob     = newJobFor
	resumeProcess = resume
)

// join puts the (suspended) process in a new kill-on-close job. On any
// failure no job is kept and the caller falls back to killing the process.
func (t *jobTree) join(pid int) {
	job, err := createJob(pid)
	if err != nil {
		return
	}
	t.mu.Lock()
	t.job = job
	t.mu.Unlock()
}

// newJobFor makes a kill-on-close job and assigns the process pid to it.
func newJobFor(pid int) (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		windows.CloseHandle(job)
		return 0, err
	}
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		windows.CloseHandle(job)
		return 0, err
	}
	defer windows.CloseHandle(h)
	if err := windows.AssignProcessToJobObject(job, h); err != nil {
		windows.CloseHandle(job)
		return 0, err
	}
	return job, nil
}

// resume lets the suspended process run. NtResumeProcess is an undocumented
// export of ntdll.dll (the same one internal/runner uses): the documented way
// is ResumeThread on the process's main thread, but os/exec closes the
// thread handle CreateProcess returns, and finding the thread again means
// enumerating the system's threads and opening one by id, which can pick the
// wrong thread or race with the process. The error carries the NTSTATUS the
// call returned, which names no value.
func resume(pid int) error {
	h, err := windows.OpenProcess(windows.PROCESS_SUSPEND_RESUME, false, uint32(pid))
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	if r, _, _ := procNtResumeProcess.Call(uintptr(h)); r != 0 {
		return fmt.Errorf("NtResumeProcess: %w", windows.NTStatus(r))
	}
	return nil
}

// detach keeps the helper from opening a console window of its own (the
// dialog is a GUI window and is unaffected: HideWindow is not set, it would
// hide the dialog's first window too) and makes the end of the context
// terminate a job object that holds the dialog's process and its children, so
// a child cannot outlive the question or keep stdout open.
//
// The process starts suspended so it joins the job before it can start a
// process of its own; afterStart (call it right after Start) assigns it and
// resumes it. When the job cannot be made or assigned, the process is still
// resumed and the cancel kills it alone. release (call it after Wait) closes
// the job, and kill-on-close ends anything still in it.
func detach(cmd *exec.Cmd) (afterStart func() error, release func()) {
	t := &jobTree{}
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW | createSuspended}
	cmd.Cancel = func() error { return t.kill(cmd) }
	afterStart = func() error {
		t.join(cmd.Process.Pid)
		return resumeProcess(cmd.Process.Pid)
	}
	release = func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		if t.job != 0 {
			_ = windows.CloseHandle(t.job)
			t.job = 0
		}
	}
	return afterStart, release
}

// systemRoot is the Windows directory as the system API reports it, not as
// an environment variable that the caller could have changed.
func systemRoot() string {
	d, err := windows.GetSystemWindowsDirectory()
	if err != nil {
		return ""
	}
	return d
}

// interactiveSession reports whether this process runs in a user session
// rather than session 0, where services live and no dialog can be seen.
func interactiveSession() bool {
	var id uint32
	if err := windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &id); err != nil {
		return false
	}
	return id != 0
}
