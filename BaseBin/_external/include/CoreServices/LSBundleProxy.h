@interface LSBundleProxy : NSObject
@property (nonatomic) NSURL *bundleURL;
@property (nonatomic,readonly) NSString *bundleExecutable;
// nil for an app that opted out of a data container, set to the per-app
// container otherwise
@property (nonatomic,readonly) NSURL *dataContainerURL;
@end