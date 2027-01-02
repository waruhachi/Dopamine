#import <Foundation/Foundation.h>
#import <libjailbreak/util.h>
#import <libroot.h>
#import <libproc.h>
#import <sys/param.h>
#import <xpc/xpc.h>
#import <bsm/libbsm.h>
extern int proc_pidpath_audittoken(audit_token_t *audittoken, void *buffer, uint32_t buffersize);
extern void xpc_connection_get_audit_token(xpc_connection_t connection, audit_token_t *token);

%hookf(NSURL *, _LSGetInboxURLForBundleIdentifier, NSString *bundleIdentifier)
{
	NSURL *origURL = %orig;
	if (![bundleIdentifier hasPrefix:@"com.apple"] && [origURL.path hasPrefix:@"/var/mobile/Library/Application Support/Containers/"]) {
		return [NSURL fileURLWithPath:JBROOT_PATH_NSSTRING(origURL.path)];
	}
	return origURL;
}

%hookf(int, _LSServer_RebuildApplicationDatabases)
{
	int r = %orig;

	dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
		// Ensure jailbreak apps are readded to icon cache after the system reloads it
		// A bit hacky, but works
		const char *uicachePath = JBROOT_PATH_CSTRING("/usr/bin/uicache");
		if (!access(uicachePath, F_OK)) {
			exec_cmd(uicachePath, "-a", NULL);
		}
	});

	return r;
}

// lsd asks this for every entitlement it gates a request on. Registering an app
// goes through an entry point that needs
// com.apple.private.coreservices.can-register-install-results (see uicache.x),
// and neither binary below carries it. Without the grant lsd answers the request
// with OSStatus -54 from performPostInstallationRegistration, which is what a
// TrollStore install surfaces as an unknown error. Grant exactly that one
// entitlement to exactly these binaries.
static bool token_may_register_apps(const audit_token_t *token)
{
	char path[4 * MAXPATHLEN];
	if (!token || proc_pidpath_audittoken((audit_token_t *)token, path, sizeof(path)) <= 0) return false;

	if (strcmp(path, JBROOT_PATH_CSTRING("/usr/bin/uicache")) == 0) return true;

	// TrollStore and TrollStore Lite install to their own paths, so the helper is
	// matched by name rather than by a location that is fixed for neither
	const char *lastComponent = strrchr(path, '/');
	return lastComponent && strcmp(lastComponent + 1, "trollstorehelper") == 0;
}

%group RegistrationEntitlement
static bool wants_install_results(CFStringRef entitlement)
{
	return entitlement && CFStringCompare(entitlement, CFSTR("com.apple.private.coreservices.can-register-install-results"), 0) == kCFCompareEqualTo;
}

%hookf(xpc_object_t, _LSCopyEntitlementValueForAuditToken, const audit_token_t *token, CFStringRef entitlement)
{
	xpc_object_t value = %orig;
	if (!value && wants_install_results(entitlement) && token_may_register_apps(token)) {
		return xpc_bool_create(true);
	}
	return value;
}

%hookf(xpc_object_t, _LSCopyEntitlementValueForXPCConnection, xpc_connection_t connection, CFStringRef entitlement)
{
	xpc_object_t value = %orig;
	if (!value && connection && wants_install_results(entitlement)) {
		audit_token_t token;
		xpc_connection_get_audit_token(connection, &token);
		if (token_may_register_apps(&token)) return xpc_bool_create(true);
	}
	return value;
}
%end

void lsdInit(void)
{
	MSImageRef coreServicesImage = MSGetImageByName("/System/Library/Frameworks/CoreServices.framework/CoreServices");
	if (coreServicesImage) {
		%init(_LSGetInboxURLForBundleIdentifier = MSFindSymbol(coreServicesImage, "__LSGetInboxURLForBundleIdentifier"),
		  _LSServer_RebuildApplicationDatabases = MSFindSymbol(coreServicesImage, "__LSServer_RebuildApplicationDatabases"));

		// A missing symbol must leave lsd unhooked here, never crash it
		void *copyEntitlement = MSFindSymbol(coreServicesImage, "__LSCopyEntitlementValueForAuditToken");
		void *copyEntitlementXPC = MSFindSymbol(coreServicesImage, "__LSCopyEntitlementValueForXPCConnection");
		NSLog(@"[rootlesshooks] lsd entitlement symbols token=%p xpc=%p", copyEntitlement, copyEntitlementXPC);
		if (copyEntitlement && copyEntitlementXPC) {
			%init(RegistrationEntitlement, _LSCopyEntitlementValueForAuditToken = copyEntitlement,
				  _LSCopyEntitlementValueForXPCConnection = copyEntitlementXPC);
		}
	}
}