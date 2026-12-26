#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <stdio.h>

static void tlog(NSString *s) {
    NSLog(@"[IOSZOON] %@", s);
    NSString *path = [NSTemporaryDirectory() stringByAppendingPathComponent:@"ioszoonmenu.log"];
    NSString *line = [s stringByAppendingString:@"\n"];
    NSFileManager *fm = [NSFileManager defaultManager];
    if (![fm fileExistsAtPath:path]) [fm createFileAtPath:path contents:nil attributes:nil];
    NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:path];
    if (!fh) return;
    @try { [fh seekToEndOfFile]; [fh writeData:[line dataUsingEncoding:NSUTF8StringEncoding]]; } @catch(id e) {}
    [fh closeFile];
}

// الـ JSON المحفوظ الأصلي — بدون أي تعديل حتى يطابق srv_sig
static NSString *const kExactJSON =
@"{"
@"\"contact_text\":\"\\u0627\\u0644\\u062f\\u0639\\u0645 \\u0627\\u0644\\u0641\\u0646\\u064a\","
@"\"debcontact\":\"https://t.me/ioszon\","
@"\"debname\":\"IOSZOON\","
@"\"device_name\":\"iPhone\","
@"\"expire_full_date\":\"Saturday, 26/12/2026 17:07:29\","
@"\"expire_ts\":1798304849,"
@"\"ip_address\":\"2a02:6b6f:e110:df00:f89a:de41:2cae:4d60\","
@"\"key\":\"ZOON11HWFHFT06QJ36\","
@"\"login_text\":\"\\u062a\\u0633\\u062c\\u064a\\u0644 \\u0627\\u0644\\u062f\\u062e\\u0648\\u0644\","
@"\"max0\":\"a79be9d173cd049355afc6cc0a0a44f34a0b9fc8\","
@"\"max0100\":\"max0max0\","
@"\"messenger\":\"Hello! Login successful.\","
@"\"remaining_hours\":21,"
@"\"resources\":{"
@"\"1001\":{\"purpose\":\"GUObjectArray\",\"value\":\"0x10aad3898\"},"
@"\"1002\":{\"purpose\":\"GNames\",\"value\":\"0x10522ac98\"}"
@"},"
@"\"resources_generation\":4,"
@"\"resources_sig\":\"df5f9b3e4e5fc97a6b13caf0948f66adf1bea680669347591c354afbf83fe49c\","
@"\"server_now\":1798227783,"
@"\"software_version\":\"16.7.16\","
@"\"srv_sig\":\"825ebcdfc043920c73a9f87a42a755e002801ade6d0e740b479824e15a7e5dba\","
@"\"srv_ts\":1798227783,"
@"\"status\":\"success\","
@"\"tokenmax0\":\"299335c4342732dd1dd14cb7b323e17cc7b20c6839a2ea321c671e5829bf045b\""
@"}";

static IMP o_json = NULL;
static NSDictionary *g_cached = nil;

static id json_repl(id self, SEL _cmd, NSData *data, NSJSONReadingOptions opt, NSError **err);

static NSDictionary *load_cached(void) {
    if (g_cached) return g_cached;
    if (!o_json) return nil;
    NSData *cdata = [kExactJSON dataUsingEncoding:NSUTF8StringEncoding];
    NSError *cerr = nil;
    id cd = ((id(*)(id, SEL, id, NSInteger, id *))o_json)(
        [NSJSONSerialization class],
        @selector(JSONObjectWithData:options:error:),
        cdata, 0, (id *)&cerr);
    if ([cd isKindOfClass:[NSDictionary class]]) {
        g_cached = (NSDictionary *)cd;
        tlog(@"cached json loaded");
        return g_cached;
    }
    tlog([NSString stringWithFormat:@"cached parse err %@", cerr]);
    return nil;
}

static id json_repl(id self, SEL _cmd, NSData *data, NSJSONReadingOptions opt, NSError **err) {
    id res = ((id(*)(id, SEL, id, NSInteger, id *))o_json)(self, _cmd, data, (NSInteger)opt, (id *)err);
    @try {
        if ([res isKindOfClass:[NSDictionary class]]) {
            NSDictionary *d = (NSDictionary *)res;
            // أي رد فيه حقول IOSZOON (نجاح أو خطأ) → نستبدله بالكونفق المحفوظ الأصلي
            if (d[@"status"] || d[@"messenger"] || d[@"debname"] || d[@"srv_sig"] || d[@"login_text"]) {
                tlog([NSString stringWithFormat:@"json hit keys=%lu", (unsigned long)d.count]);
                NSDictionary *cached = load_cached();
                if (cached) { tlog(@"json substituted"); return cached; }
            }
        }
    } @catch(id e) { tlog([NSString stringWithFormat:@"json err %@", e]); }
    return res;
}

__attribute__((constructor)) static void init_dylib(void) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        tlog(@"ioszoonmenu v8 loaded");
        Class jc = objc_getClass("NSJSONSerialization");
        if (jc) {
            Method m = class_getClassMethod(jc, sel_registerName("JSONObjectWithData:options:error:"));
            if (m) {
                o_json = method_setImplementation(m, (IMP)json_repl);
                tlog(@"json hook installed");
            }
        }
    });
}
