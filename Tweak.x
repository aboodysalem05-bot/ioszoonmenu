#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <stdio.h>
#import <string.h>
#include <CommonCrypto/CommonHMAC.h>
#include "fishhook.h"

static void tlog(NSString *s) {
    if (!s) return;
    NSLog(@"[IOSZOON] %s", [s UTF8String]);
    NSString *path = [NSTemporaryDirectory() stringByAppendingPathComponent:@"ioszoonmenu.log"];
    NSString *line = [s stringByAppendingString:@"\n"];
    NSFileManager *fm = [NSFileManager defaultManager];
    if (![fm fileExistsAtPath:path]) [fm createFileAtPath:path contents:nil attributes:nil];
    NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:path];
    if (!fh) return;
    @try { [fh seekToEndOfFile]; [fh writeData:[line dataUsingEncoding:NSUTF8StringEncoding]]; } @catch(id e) {}
    [fh closeFile];
}

static NSString *g_appUDID = nil;

static void capture_udid(const void *data, size_t len) {
    if (len < 12) return;
    const char *s = (const char *)data;
    if (memcmp(s, "get_udid|", 9) != 0) return;
    size_t i = 9, j = i;
    while (j < len && s[j] != '|' && s[j] != 0) j++;
    if (j > i && j <= 80) {
        NSString *u = [[NSString alloc] initWithBytes:s + i length:j - i encoding:NSUTF8StringEncoding];
        if (u.length > 0) g_appUDID = u;
    }
}

static void (*orig_CCHmac)(CCHmacAlgorithm, const void *, size_t, const void *, size_t, void *);
static void repl_CCHmac(CCHmacAlgorithm algo, const void *key, size_t keyLen, const void *data, size_t dataLen, void *macOut) {
    if (orig_CCHmac) orig_CCHmac(algo, key, keyLen, data, dataLen, macOut);
    @try { capture_udid(data, dataLen); } @catch(id e) {}
}

static NSString *const kFakeKey = @"ZOON11HWFHFT06QJ36";

static NSString *detect_scheme(void) {
    @try {
        NSDictionary *info = [[NSBundle mainBundle] infoDictionary];
        for (NSDictionary *t in info[@"CFBundleURLTypes"]) {
            NSArray *arr = t[@"CFBundleURLSchemes"];
            if (arr.count) return arr[0];
        }
    } @catch(id e) {}
    return @"fb1979447509033428";
}
static NSString *real_model(void) {
    @try { return [[UIDevice currentDevice] model] ?: @"iPad"; } @catch(id e) { return @"iPad"; }
}

static void deliver_callback(NSString *scheme) {
    NSString *udid = g_appUDID ?: @"73BD8DF-5552-42D2-BDF2-7BECD3488F3D";
    NSString *url_s = [NSString stringWithFormat:@"%@://udid?udid=%@&deviceModel=%@&key=%@",
                       scheme, udid, real_model(), kFakeKey];
    NSURL *url = [NSURL URLWithString:url_s];
    tlog([NSString stringWithFormat:@"deliver cb: %@", url_s]);
    SEL s2 = @selector(openURL:options:completionHandler:);
    ((void(*)(id,SEL,id,id,id))objc_msgSend)([UIApplication sharedApplication], s2, url, @{}, ^(BOOL ok){
        tlog([NSString stringWithFormat:@"system openURL cb ok=%d", ok]);
    });
}

static IMP o_openurl = NULL;
static void openurl_repl(id self, SEL _cmd, NSURL *url, id options, void (^completion)(BOOL)) {
    NSString *u = url.absoluteString ?: @"";
    if ([u rangeOfString:@"ioszoon.com/udid/profile"].location != NSNotFound) {
        tlog([NSString stringWithFormat:@"intercept profile: %@", u]);
        NSString *scheme = detect_scheme();
        NSRange r = [u rangeOfString:@"openurl="];
        if (r.location != NSNotFound) {
            NSString *rest = [u substringFromIndex:r.location + 8];
            NSRange amp = [rest rangeOfString:@"&"];
            if (amp.location != NSNotFound) rest = [rest substringToIndex:amp.location];
            NSRange col = [rest rangeOfString:@"://"];
            if (col.location != NSNotFound) scheme = [rest substringToIndex:col.location];
        }
        if (completion) completion(YES);
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            deliver_callback(scheme);
        });
        return;
    }
    ((void(*)(id,SEL,id,id,id))o_openurl)(self, _cmd, url, options, completion);
}

static IMP o_json = NULL;
static NSDictionary *g_cached = nil;
static id json_repl(id self, SEL _cmd, NSData *data, NSJSONReadingOptions opt, NSError **err);

static NSString *const kExactJSON =
@"{"
@"\"contact_text\":\"\\u0627\\u0644\\u062f\\u0639\\u0645 \\u0627\\u0644\\u0641\\u0646\\u064a\","
@"\"debcontact\":\"https://t.me/ioszon\","
@"\"debname\":\"IOSZOON\","
@"\"device_name\":\"iPad\","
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

static NSDictionary *load_cached(void) {
    if (g_cached) return g_cached;
    if (!o_json) return nil;
    NSData *cdata = [kExactJSON dataUsingEncoding:NSUTF8StringEncoding];
    NSError *cerr = nil;
    id cd = ((id(*)(id, SEL, id, NSInteger, id *))o_json)([NSJSONSerialization class], @selector(JSONObjectWithData:options:error:), cdata, 0, (id *)&cerr);
    if ([cd isKindOfClass:[NSDictionary class]]) { g_cached = (NSDictionary *)cd; return g_cached; }
    return nil;
}
static id json_repl(id self, SEL _cmd, NSData *data, NSJSONReadingOptions opt, NSError **err) {
    id res = ((id(*)(id, SEL, id, NSInteger, id *))o_json)(self, _cmd, data, (NSInteger)opt, (id *)err);
    @try {
        if ([res isKindOfClass:[NSDictionary class]]) {
            NSDictionary *d = (NSDictionary *)res;
            if (d[@"srv_sig"] != nil || d[@"debname"] != nil || d[@"login_text"] != nil) {
                tlog(@"json hit -> substituted");
                NSDictionary *cached = load_cached();
                if (cached) return cached;
            }
        }
    } @catch(id e) {}
    return res;
}

static IMP o_confirm = NULL, o_showErr = NULL, o_isCand = NULL;

static void confirm_repl(id self, SEL _cmd) {
    tlog(@"CONFIRM tapped");
    if (o_confirm) ((void(*)(id,SEL))o_confirm)(self, _cmd);
}
static void showErr_repl(id self, SEL _cmd, id msg) {
    @try { tlog([NSString stringWithFormat:@"SHOWERR: %@", msg]); } @catch(id e){}
    if (o_showErr) ((void(*)(id,SEL,id))o_showErr)(self, _cmd, msg);
}
static BOOL isCand_repl(id self, SEL _cmd, id arg) {
    tlog(@"isCandidateLocallyValid called -> YES");
    return YES;
}

static void install_confirm_hooks(void) {
    Class vc = objc_getClass("r8W4jQ");
    if (!vc) { tlog(@"r8W4jQ missing"); return; }
    Method m;
    m = class_getInstanceMethod(vc, sel_registerName("confirmTapped"));
    if (m && !o_confirm) { o_confirm = method_setImplementation(m, (IMP)confirm_repl); tlog(@"hook confirmTapped"); }
    m = class_getInstanceMethod(vc, sel_registerName("showErrorMessage:"));
    if (m && !o_showErr) { o_showErr = method_setImplementation(m, (IMP)showErr_repl); tlog(@"hook showErrorMessage"); }
    m = class_getInstanceMethod(vc, sel_registerName("isCandidateLocallyValid:"));
    if (m && !o_isCand) { o_isCand = method_setImplementation(m, (IMP)isCand_repl); tlog(@"hook isCandidateLocallyValid"); }
}

__attribute__((constructor)) static void init_dylib(void) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        tlog(@"ioszoonmenu v37 loaded");
        tlog([NSString stringWithFormat:@"scheme=%@", detect_scheme()]);
        struct rebinding r[] = { { "CCHmac", (void *)repl_CCHmac, (void **)&orig_CCHmac } };
        rebind_symbols(r, 1);
        Class jc = objc_getClass("NSJSONSerialization");
        if (jc) {
            Method m = class_getClassMethod(jc, sel_registerName("JSONObjectWithData:options:error:"));
            if (m) o_json = method_setImplementation(m, (IMP)json_repl);
        }
        Class app = objc_getClass("UIApplication");
        if (app) {
            Method mo = class_getInstanceMethod(app, sel_registerName("openURL:options:completionHandler:"));
            if (mo) o_openurl = method_setImplementation(mo, (IMP)openurl_repl);
        }
        install_confirm_hooks();
        tlog(@"hooks installed");
    });
}
