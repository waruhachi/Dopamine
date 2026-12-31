#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/mman.h>
#include <mach/mach.h>

#include "machomerger_hook.h"
#include "dyld_jbinfo.h"
#include "dyld.h"

// The sandbox profile of com.apple.WebKit.GPU only allows files inside /System/Library and /usr/lib to be mapped as executable
// Unlike other profiles, it does not respect the com.apple.sandbox.executable extension that we consume during check-in
// So dyld can read dylibs inside jbroot, but mapping their executable segments fails and no tweak can be loaded
// We solve this here by mapping such a segment read-only and then making a virtual copy of that mapping executable
// The copy is still backed by the file on disk, so it does not use more memory than a regular mapping
// Only segments of up to 32 KB get duplicated, since the kernel does not make virtual copies that small
// If any of this fails, dyld gets the original error

#if IOS < 18

extern kern_return_t mach_vm_copy(vm_map_t target_task, mach_vm_address_t source_address, mach_vm_size_t size, mach_vm_address_t dest_address);

bool gIsWebKitGPU = false;

void webkit_gpu_fix_init(char **envp)
{
	// The apple array starts right after the NULL that terminates envp
	char **applep = envp;
	while (*applep) applep++;
	applep++;

	const char *executablePath = _simple_getenv(applep, "executable_path");
	if (!executablePath) return;

	// Up to iOS 17.4 this process is an XPC service, later it is an extension, but its executable always has the same name
	const char *suffix = "/com.apple.WebKit.GPU";
	size_t executablePathLen = strlen(executablePath);
	size_t suffixLen = strlen(suffix);
	if (executablePathLen < suffixLen) return;

	gIsWebKitGPU = !strcmp(&executablePath[executablePathLen - suffixLen], suffix);
}

static bool is_file_in_jbroot(int fd)
{
	char *jbroot = jbinfo_get_jbroot();
	if (!jbroot) return false;

	char path[PATH_MAX];
	if (fcntl(fd, F_GETPATH, path) != 0) return false;

	size_t jbrootLen = strlen(jbroot);
	return !strncmp(path, jbroot, jbrootLen) && path[jbrootLen] == '/';
}

static bool map_executable_copy(void *addr, size_t len, int prot, int fd, off_t offset)
{
	void *src = (void *)msyscall_errno(0xC5, NULL, len, PROT_READ, MAP_PRIVATE, fd, offset);
	if (src == MAP_FAILED) return false;

	// dyld has already reserved the memory at addr, so it can be overwritten
	kern_return_t kr = mach_vm_copy(mach_task_self(), (mach_vm_address_t)src, len, (mach_vm_address_t)addr);
	vm_deallocate(mach_task_self(), (vm_address_t)src, len);
	if (kr != KERN_SUCCESS) return false;

	return vm_protect(mach_task_self(), (vm_address_t)addr, len, false, prot) == KERN_SUCCESS;
}

void *HOOK(__mmap)(void *addr, size_t len, int prot, int flags, int fd, off_t offset)
{
	void *r = (void *)msyscall_errno(0xC5, addr, len, prot, flags, fd, offset);

	if (r == MAP_FAILED && gIsWebKitGPU && jbinfo_is_checked_in()) {
		if (prot == (PROT_READ | PROT_EXEC) && (flags & (MAP_FIXED | MAP_PRIVATE | MAP_ANON)) == (MAP_FIXED | MAP_PRIVATE)) {
			if (is_file_in_jbroot(fd) && map_executable_copy(addr, len, prot, fd, offset)) {
				return addr;
			}
		}
	}

	return r;
}

#endif
