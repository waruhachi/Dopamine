#import <Foundation/Foundation.h>
#import <mach-o/dyld.h>
#include <string.h>

// This constructor runs in every process on the system, and some of them reach
// it before an autorelease pool is in place: an autoreleased NSString here
// crashes fileproviderd and fileindexerd, so the name is matched as plain C.
static const char *getProcessName(void)
{
	static char executablePath[PATH_MAX];
	uint32_t executablePathSize = sizeof(executablePath);
	if (_NSGetExecutablePath(executablePath, &executablePathSize) != 0) return "";

	const char *lastComponent = strrchr(executablePath, '/');
	return lastComponent ? lastComponent + 1 : executablePath;
}

%ctor
{
	const char *processName = getProcessName();

	if (!strcmp(processName, "cfprefsd")) {
		extern void cfprefsdInit(void);
		cfprefsdInit();
	}
	else if (!strcmp(processName, "SpringBoard")) {
		extern void springboardInit(void);
		springboardInit();
	}
	else if (!strcmp(processName, "uicache")) {
		extern void uicacheInit(void);
		uicacheInit();
	}
	else if (!strcmp(processName, "lsd")) {
		extern void lsdInit(void);
		lsdInit();
	}
	else if (!strcmp(processName, "trollstorehelper")) {
		extern void registrationBridgeInit(void);
		registrationBridgeInit();
	}
}
