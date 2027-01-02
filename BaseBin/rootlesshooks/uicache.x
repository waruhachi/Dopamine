#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <crt_externs.h>
#import <libjailbreak/jbclient_xpc.h>
#import <libroot.h>
#import <CoreServices/LSBundleProxy.h>
#import <CoreServices/LSApplicationProxy.h>
#import <CoreServices/LSApplicationWorkspace.h>

// iOS 27 removed -[LSApplicationWorkspace registerApplicationDictionary:]. The
// method is still there but only logs "You cannot use ... to register
// applications anymore" and fails, so uicache can no longer add jailbreak apps
// (Sileo included) to the icon cache.
//
// The entry point that still takes the same per-app dictionary is
//   -registerContainerizedApplicationWithInfoDictionaries:operationUUID:
//        requestContext:saveObserver:registrationError:
// which wants an array of those dictionaries and returns an LSRecordPromise,
// or nil with an error. lsd only serves it to clients holding
// com.apple.private.coreservices.can-register-install-results, which uicache
// does not have; the lsd half of this fix (lsd.x) answers that check for it.

static BOOL (*orig_registerApplicationDictionary)(id, SEL, NSDictionary *);

static BOOL register_through_containerized_entry_point(id self, SEL containerized, NSDictionary *dictionary)
{
	NSError *error = nil;
	id promise = nil;
	@try {
		promise = ((id (*)(id, SEL, NSArray *, NSUUID *, id, id, NSError **))objc_msgSend)(self, containerized, @[dictionary], [NSUUID UUID], nil, nil, &error);
	}
	@catch (NSException *exception) {
		NSLog(@"[rootlesshooks] registration of %@ threw %@: %@", dictionary[@"Path"], exception.name, exception.reason);
		return NO;
	}
	if (!promise) {
		NSLog(@"[rootlesshooks] registration of %@ failed: %@", dictionary[@"Path"], error);
		return NO;
	}
	return YES;
}

static BOOL new_registerApplicationDictionary(id self, SEL _cmd, NSDictionary *dictionary)
{
	SEL containerized = NSSelectorFromString(@"registerContainerizedApplicationWithInfoDictionaries:operationUUID:requestContext:saveObserver:registrationError:");
	if (!dictionary || ![self respondsToSelector:containerized]) {
		return orig_registerApplicationDictionary(self, _cmd, dictionary);
	}

	return register_through_containerized_entry_point(self, containerized, dictionary);
}

// A record written before the entitlement was added still hands the app a real
// data container, which on iOS 27 means it cannot launch. uicache -a only
// registers bundles LaunchServices does not know, so such a record is never
// revisited on its own; dropping it lets the registration pass add the app back
// from the patched bundle. An app that opted out of a container reports no data
// container at all, so a working app is never touched.
//
// The boot pass is skipped because registration does not take that early, and a
// record nothing re-adds would leave the app with no icon. The first uicache that
// registers anything after boot does the work instead.
static void drop_stale_container_registration(NSBundle *bundle)
{
	NSString *identifier = bundle.bundleIdentifier;
	if (!identifier || !bundle.bundleURL) return;

	// %c() keeps LaunchServices out of this dylib's link, which matters because
	// rootlesshooks is loaded into every process on the system
	LSApplicationProxy *proxy = [%c(LSApplicationProxy) applicationProxyForIdentifier:identifier];
	if (!proxy.isInstalled || !proxy.dataContainerURL) return;

	[[%c(LSApplicationWorkspace) defaultWorkspace] unregisterApplication:bundle.bundleURL];
}

// Only the modes that go on to register are allowed to drop a record, so a query
// such as uicache -i never leaves an app unregistered.
static bool uicache_run_registers(void)
{
	if (getenv("DOPAMINE_UICACHE_STARTUP")) return false;

	int count = *_NSGetArgc();
	char **arguments = *_NSGetArgv();
	if (!arguments) return false;

	for (int i = 1; i < count; i++) {
		if (!arguments[i]) continue;
		if (!strcmp(arguments[i], "-a") || !strcmp(arguments[i], "--all") ||
		    !strcmp(arguments[i], "-p") || !strcmp(arguments[i], "--path")) return true;
	}

	return false;
}

// An app that LaunchServices gives a data container to is killed at launch on
// iOS 27, before dyld maps its first library, so every app in the jailbreak root
// is given the entitlement that opts out of one. This happens before uicache
// registers anything, because LaunchServices reads a bundle's entitlements once
// per run and would not see a bundle changed during registration until the next
// one. jbserver does the work: it runs as root and owns the trust cache.
static void fix_jailbreak_app_containers(void)
{
	// libjailbreak's own get_jbroot only answers inside jbserver, so the path
	// comes from libroot, which every client process can resolve
	NSString *applications = JBROOT_PATH_NSSTRING(@"/Applications");
	if (!applications) return;

	NSArray<NSString *> *names = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:applications error:nil];
	bool registers = uicache_run_registers();

	for (NSString *name in names) {
		if (![name.pathExtension isEqualToString:@"app"]) continue;

		// The caller is a constructor, so each bundle gets its own pool
		@autoreleasepool {
			NSBundle *bundle = [NSBundle bundleWithPath:[applications stringByAppendingPathComponent:name]];
			if (!bundle.executablePath) continue;

			jbclient_systemwide_fix_app_container(bundle.executablePath.fileSystemRepresentation);
			if (registers) {
				drop_stale_container_registration(bundle);
			}
		}
	}
}

// Sends the removed entry point to the one iOS 27 still serves. Anything that
// registers an app needs this, not just uicache: trollstorehelper calls the old
// method too, and without the bridge its install fails with an unknown error.
static bool install_registration_bridge(void)
{
	Class workspaceClass = objc_getClass("LSApplicationWorkspace");
	SEL containerized = NSSelectorFromString(@"registerContainerizedApplicationWithInfoDictionaries:operationUUID:requestContext:saveObserver:registrationError:");
	// Only where the replacement entry point exists; older systems keep the working original
	if (!workspaceClass || !class_getInstanceMethod(workspaceClass, containerized)) return false;

	Method method = class_getInstanceMethod(workspaceClass, @selector(registerApplicationDictionary:));
	if (!method) return false;

	orig_registerApplicationDictionary = (BOOL (*)(id, SEL, NSDictionary *))method_setImplementation(method, (IMP)new_registerApplicationDictionary);
	return true;
}

void uicacheInit(void)
{
	if (!install_registration_bridge()) return;

	fix_jailbreak_app_containers();
}

// The container pass deliberately stays out of this one: it walks every bundle
// in the jailbreak root and talks to jbserver for each, which is work uicache
// should do once rather than something every install helper repeats.
void registrationBridgeInit(void)
{
	install_registration_bridge();
}
