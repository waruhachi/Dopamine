#ifndef APPFIXUP_H
#define APPFIXUP_H

#define JBAPP_FIXUP_UNCHANGED 0
#define JBAPP_FIXUP_APPLIED   1

// Adds com.apple.private.security.no-container to an app main executable that
// does not have it, re-signs it ad hoc and trusts the new cdhash.
//
// On iOS 27 an app that is given a data container is killed by the code signing
// monitor at the start of dyld, before its first library is mapped, so apps
// installed outside the App Store only start when they opt out of a container.
// Sileo and NewTerm carry the entitlement themselves; Filza and TrollStore Lite
// do not, and never reach their first instruction without this.
//
// Returns JBAPP_FIXUP_APPLIED when the file was rewritten, JBAPP_FIXUP_UNCHANGED
// when nothing was needed, and a negative value when the file could not safely
// be changed. Only thin arm64 images are handled; everything else is left alone.
int jbapp_ensure_no_container(const char *executablePath);

#endif
