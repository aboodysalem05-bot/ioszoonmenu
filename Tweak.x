// language: Objective-C++, target: iOS arm64, file: Tweak.x
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <mach-o/dyld.h>
#import <stdio.h>
#import <string.h>
#include <CommonCrypto/CommonHMAC.h>
#include "fishhook.h"

static void tlog(NSString *s) {
    if (!s) return;
    NSString *path = [NSTemporaryDirectory() stringByAppendingPathComponent:@"ioszoonmenu.log"];
    NSString *line = [s stringByAppendingString:@"\n"];
    NSFileManager *fm = [NSFileManager defaultManager];
    if (![fm fileExistsAtPath:path]) [fm createFileAtPath:path contents:nil attributes:nil];
    NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:path];
    if (!fh) return;
    @try { [fh seekToEndOfFile]; [fh writeData:[line dataUsingEncoding:NSUTF8StringEncoding]]; } @catch(id e) {}
    [fh closeFile];
}

static uintptr_t find_base(const char *needle) {
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *n = _dyld_get_image_name(i);
        if (n && strstr(n, needle)) return (uintptr_t)_dyld_get_image_header(i);
    }
    return 0;
}

static NSString *g_appUDID = nil;
static const unsigned long long kOffGUObjectArray = 0x856B898ULL;
static const unsigned long long kOffGNames        = 0x2CC2C98ULL;
static const char *kFallbackUDID = "00008110-001A2B3C4D5E6F70";
static const char *kKey = "ZOON11HWFHFT06QJ36";

static void capture_udid(const void *data, size_t len) {
    if (!data || len < 12) return;
    const char *s = (const char *)data;
    if (memcmp(s, "get_udid|", 9) != 0) return;
    size_t i = 9, j = i;
    while (j < len && s[j] != '|' && s[j] != 0) j++;
    if (j > i && j <= 80) {
        NSString *u = [[NSString alloc] initWithBytes:s + i length:j - i encoding:NSUTF8StringEncoding];
        if (u.length > 0) g_appUDID = u;
    }
}

static unsigned char g_srvSig[32], g_resSig[32];
static int g_sigReady = 0;
static void prepare_sigs(void) {
    if (g_sigReady) return;
    const char *h1 = "825ebcdfc043920c73a9f87a42a755e002801ade6d0e740b479824e15a7e5dba";
    const char *h2 = "df5f9b3e4e5fc97a6b13caf0948f66adf1bea680669347591c354afbf83fe49c";
    for (int i = 0; i < 32; i++) {
        unsigned int a, b;
        sscanf(h1 + i*2, "%2x", &a); g_srvSig[i] = (unsigned char)a;
        sscanf(h2 + i*2, "%2x", &b); g_resSig[i] = (unsigned char)b;
    }
    g_sigReady = 1;
}

static const void *mem_find(const void *hay, size_t hlen, const char *needle, size_t nlen) {
    if (!hay || nlen == 0 || hlen < nlen) return NULL;
    const char *h = (const char *)hay;
    for (size_t i = 0; i + nlen <= hlen; i++)
        if (h[i] == needle[0] && memcmp(h + i, needle, nlen) == 0) return h + i;
    return NULL;
}

static void (*orig_CCHmac)(CCHmacAlgorithm, const void *, size_t, const void *, size_t, void *);
static void repl_CCHmac(CCHmacAlgorithm algo, const void *key, size_t keyLen, const void *data, size_t dataLen, void *macOut) {
    if (orig_CCHmac) orig_CCHmac(algo, key, keyLen, data, dataLen, macOut);
    @try {
        if (!g_sigReady) prepare_sigs();
        if (!data || !macOut) return;
        capture_udid(data, dataLen);
        int isSrv = (dataLen > 3 && memcmp(data, "ok|", 3) == 0) ||
                    (dataLen > 6 && memcmp(data, "error|", 6) == 0) ||
                    (mem_find(data, dataLen, "srv_sig", 7) != NULL);
        int isRes = (mem_find(data, dataLen, "GUObjectArray", 13) != NULL) ||
                    (mem_find(data, dataLen, "resources_sig", 13) != NULL);
        if (isSrv) memcpy(macOut, g_srvSig, 32);
        else if (isRes) memcpy(macOut, g_resSig, 32);
    } @catch(id e) {}
}

static NSString *real_model(void) {
    @try { return [[UIDevice currentDevice] model] ?: @"iPad"; } @catch(id e) { return @"iPad"; }
}

static NSString *current_udid(void) {
    if (g_appUDID && g_appUDID.length > 0) return g_appUDID;
    return [NSString stringWithUTF8String:kFallbackUDID];
}

static NSString *build_exact_json(void) {
    uintptr_t sbase = find_base("ShadowTrackerExtra");
    unsigned long long gu = sbase ? (unsigned long long)(sbase + kOffGUObjectArray) : 0x10aad3898ULL;
    unsigned long long gn = sbase ? (unsigned long long)(sbase + kOffGNames)        : 0x10522ac98ULL;
    NSString *rm = real_model();
    return [NSString stringWithFormat:
        @"{"
        @"\"contact_text\":\"\\u0627\\u0644\\u062f\\u0639\\u0645 \\u0627\\u0644\\u0641\\u0646\\u064a\","
        @"\"debcontact\":\"https://t.me/ioszon\","
        @"\"debname\":\"IOSZOON\","
        @"\"device_name\":\"%@\","
        @"\"expire_full_date\":\"Friday, 01/01/2100 00:00:00\","
        @"\"expire_ts\":4102444800,"
        @"\"ip_address\":\"127.0.0.1\","
        @"\"key\":\"%s\","
        @"\"login_text\":\"\\u062a\\u0633\\u062c\\u064a\\u0644 \\u0627\\u0644\\u062f\\u062e\\u0648\\u0644\","
        @"\"max0\":\"a79be9d173cd049355afc6cc0a0a44f34a0b9fc8\","
        @"\"max0100\":\"max0max0\","
        @"\"messenger\":\"Hello! Login successful.\","
        @"\"remaining_hours\":999999,"
        @"\"resources\":{"
        @"\"1001\":{\"purpose\":\"GUObjectArray\",\"value\":\"0x%llx\"},"
        @"\"1002\":{\"purpose\":\"GNames\",\"value\":\"0x%llx\"}"
        @"},"
        @"\"resources_generation\":4,"
        @"\"resources_sig\":\"df5f9b3e4e5fc97a6b13caf0948f66adf1bea680669347591c354afbf83fe49c\","
        @"\"server_now\":1798227783,"
        @"\"software_version\":\"16.7.16\","
        @"\"srv_sig\":\"825ebcdfc043920c73a9f87a42a755e002801ade6d0e740b479824e15a7e5dba\","
        @"\"srv_ts\":1798227783,"
        @"\"status\":\"success\","
        @"\"tokenmax0\":\"299335c4342732dd1dd14cb7b323e17cc7b20c6839a2ea321c671e5829bf045b\""
        @"}", rm, kKey, gu, gn];
}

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

static void deliver_callback(NSString *scheme) {
    NSString *u = current_udid();
    NSString *url_s = [NSString stringWithFormat:@"%@://udid?udid=%@&deviceModel=%@&key=%s",
                       scheme, u, real_model(), kKey];
    NSURL *url = [NSURL URLWithString:url_s];
    tlog([NSString stringWithFormat:@"deliver cb: %@", url_s]);
    SEL s2 = @selector(openURL:options:completionHandler:);
    ((void(*)(id,SEL,id,id,id))objc_msgSend)([UIApplication sharedApplication], s2, url, @{}, ^(BOOL ok){});
}

static IMP o_openurl = NULL;
static void openurl_repl(id self, SEL _cmd, NSURL *url, id options, void (^completion)(BOOL)) {
    NSString *u = url.absoluteString ?: @"";
    if ([u rangeOfString:@"ioszoon.com/udid/profile"].location != NSNotFound) {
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
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            deliver_callback(scheme);
        });
        return;
    }
    ((void(*)(id,SEL,id,id,id))o_openurl)(self, _cmd, url, options, completion);
}

static IMP o_json = NULL;
static NSDictionary *g_cached = nil;
static id json_repl(id self, SEL _cmd, NSData *data, NSJSONReadingOptions opt, NSError **err);

static NSDictionary *load_cached(void) {
    if (g_cached) return g_cached;
    if (!o_json) return nil;
    NSString *js = build_exact_json();
    NSData *cdata = [js dataUsingEncoding:NSUTF8StringEncoding];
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
                NSDictionary *cached = load_cached();
                if (cached) return cached;
            }
        }
    } @catch(id e) {}
    return res;
}

static NSHTTPURLResponse *fake_200(NSURL *url) {
    return [[NSHTTPURLResponse alloc] initWithURL:url statusCode:200 HTTPVersion:@"HTTP/1.1"
                                    headerFields:@{@"Content-Type":@"application/json"}];
}

static NSData *get_udid_json(void) {
    NSString *u = current_udid();
    NSString *rm = real_model();
    NSString *base = build_exact_json();
    NSString *js = [NSString stringWithFormat:
        @"{\"udid\":\"%@\",\"status\":\"success\",\"registered\":true,\"activated\":true,\"deviceModel\":\"%@\",\"key\":\"%s\",%@",
        u, rm, kKey, [base substringFromIndex:1]];
    return [js dataUsingEncoding:NSUTF8StringEncoding];
}

static IMP o_dt_req_cb = NULL, o_dt_url_cb = NULL;
static id handle_zoon(NSURLRequest *req, void (^cb)(NSData*, NSURLResponse*, NSError*), id orig, id self, SEL _cmd) {
    NSString *u = req.URL.absoluteString ?: @"";
    NSHTTPURLResponse *resp = fake_200(req.URL);
    if ([u rangeOfString:@"get_udid" options:NSCaseInsensitiveSearch].location != NSNotFound) {
        NSData *cached = get_udid_json();
        dispatch_async(dispatch_get_main_queue(), ^{ if (cb) cb(cached, resp, nil); });
        void (^noop)(NSData*, NSURLResponse*, NSError*) = ^(NSData*d, NSURLResponse*r, NSError*e){};
        return ((id(*)(id,SEL,id,id))orig)(self, _cmd, req, noop);
    }
    NSData *cached = [build_exact_json() dataUsingEncoding:NSUTF8StringEncoding];
    dispatch_async(dispatch_get_main_queue(), ^{ if (cb) cb(cached, resp, nil); });
    void (^noop)(NSData*, NSURLResponse*, NSError*) = ^(NSData*d, NSURLResponse*r, NSError*e){};
    return ((id(*)(id,SEL,id,id))orig)(self, _cmd, req, noop);
}
static id dt_req_cb(id self, SEL _cmd, NSURLRequest *req, void (^cb)(NSData*, NSURLResponse*, NSError*)) {
    NSString *u = req.URL.absoluteString ?: @"";
    if ([u rangeOfString:@"ioszoon.com"].location != NSNotFound) return handle_zoon(req, cb, (id)o_dt_req_cb, self, _cmd);
    return ((id(*)(id,SEL,id,id))o_dt_req_cb)(self, _cmd, req, cb);
}
static id dt_url_cb(id self, SEL _cmd, NSURL *url, void (^cb)(NSData*, NSURLResponse*, NSError*)) {
    NSString *u = url.absoluteString ?: @"";
    if ([u rangeOfString:@"ioszoon.com"].location != NSNotFound) {
        NSURLRequest *req = [NSURLRequest requestWithURL:url];
        return handle_zoon(req, cb, (id)o_dt_url_cb, self, _cmd);
    }
    return ((id(*)(id,SEL,id,id))o_dt_url_cb)(self, _cmd, url, cb);
}

static id ret_udid(id self, SEL _cmd) { return current_udid(); }
static id ret_model(id self, SEL _cmd) { return real_model(); }
static id ret_key(id self, SEL _cmd) { return [NSString stringWithUTF8String:kKey]; }
static IMP o_udid = NULL, o_model = NULL, o_key = NULL;
static id udid_repl(id self, SEL _cmd) { return current_udid(); }
static id model_repl(id self, SEL _cmd) { return real_model(); }
static id key_repl(id self, SEL _cmd) { return [NSString stringWithUTF8String:kKey]; }

static IMP o_ud_obj = NULL, o_ud_str = NULL, o_ud_bool = NULL;
static id ud_obj_repl(id self, SEL _cmd, id key) {
    NSString *k = [key isKindOfClass:[NSString class]] ? (NSString *)key : @"";
    NSString *low = [k lowercaseString];
    if ([low rangeOfString:@"udid"].location != NSNotFound) return current_udid();
    if ([low rangeOfString:@"model"].location != NSNotFound) return real_model();
    if ([low rangeOfString:@"key"].location != NSNotFound) return [NSString stringWithUTF8String:kKey];
    return ((id(*)(id,SEL,id))o_ud_obj)(self, _cmd, key);
}
static id ud_str_repl(id self, SEL _cmd, id key) {
    NSString *k = [key isKindOfClass:[NSString class]] ? (NSString *)key : @"";
    NSString *low = [k lowercaseString];
    if ([low rangeOfString:@"udid"].location != NSNotFound) return current_udid();
    if ([low rangeOfString:@"model"].location != NSNotFound) return real_model();
    if ([low rangeOfString:@"key"].location != NSNotFound) return [NSString stringWithUTF8String:kKey];
    return ((id(*)(id,SEL,id))o_ud_str)(self, _cmd, key);
}
static BOOL ud_bool_repl(id self, SEL _cmd, id key) {
    NSString *k = [key isKindOfClass:[NSString class]] ? (NSString *)key : @"";
    NSString *low = [k lowercaseString];
    if ([low rangeOfString:@"setup"].location != NSNotFound ||
        [low rangeOfString:@"regist"].location != NSNotFound ||
        [low rangeOfString:@"activat"].location != NSNotFound ||
        [low rangeOfString:@"udid"].location != NSNotFound ||
        [low rangeOfString:@"done"].location != NSNotFound) return YES;
    return ((BOOL(*)(id,SEL,id))o_ud_bool)(self, _cmd, key);
}
static IMP o_kc_str = NULL;
static id kc_str_repl(id self, SEL _cmd, id key) {
    NSString *k = [key isKindOfClass:[NSString class]] ? (NSString *)key : @"";
    NSString *low = [k lowercaseString];
    if ([low rangeOfString:@"udid"].location != NSNotFound) return current_udid();
    if ([low rangeOfString:@"model"].location != NSNotFound) return real_model();
    if ([low rangeOfString:@"key"].location != NSNotFound) return [NSString stringWithUTF8String:kKey];
    return ((id(*)(id,SEL,id))o_kc_str)(self, _cmd, key);
}

static void swizzle_getters(const char *clsName) {
    Class c = objc_getClass(clsName);
    if (!c) return;
    unsigned int n = 0;
    Method *list = class_copyMethodList(c, &n);
    if (!list) return;
    for (unsigned i = 0; i < n; i++) {
        const char *nm = sel_getName(method_getName(list[i]));
        if (!nm || strchr(nm, ':')) continue;
        NSString *low = [[NSString stringWithUTF8String:nm] lowercaseString];
        IMP repl = NULL;
        if ([low rangeOfString:@"udid"].location != NSNotFound) repl = (IMP)ret_udid;
        else if ([low rangeOfString:@"devicemodel"].location != NSNotFound) repl = (IMP)ret_model;
        else if ([low isEqualToString:@"key"] || [low rangeOfString:@"savedkey"].location != NSNotFound) repl = (IMP)ret_key;
        if (repl) method_setImplementation(list[i], repl);
    }
    free(list);
}

static void swizzle_fcuuid(void) {
    Class fcu = objc_getClass("FCUUID");
    if (!fcu) return;
    Class meta = object_getClass(fcu);
    unsigned int n = 0;
    Method *ml = class_copyMethodList(meta, &n);
    for (unsigned i = 0; i < n; i++) {
        const char *nm = sel_getName(method_getName(ml[i]));
        if (!nm) continue;
        NSString *low = [[NSString stringWithUTF8String:nm] lowercaseString];
        if ([low rangeOfString:@"uuidfordevice"].location != NSNotFound || [low rangeOfString:@"udid"].location != NSNotFound) {
            const char *types = method_getTypeEncoding(ml[i]);
            if (types && types[0] == '@') method_setImplementation(ml[i], (IMP)ret_udid);
        }
    }
    free(ml);
    ml = class_copyMethodList(fcu, &n);
    for (unsigned i = 0; i < n; i++) {
        const char *nm = sel_getName(method_getName(ml[i]));
        if (!nm) continue;
        NSString *low = [[NSString stringWithUTF8String:nm] lowercaseString];
        if ([low rangeOfString:@"uuidfordevice"].location != NSNotFound || [low rangeOfString:@"udid"].location != NSNotFound) {
            const char *types = method_getTypeEncoding(ml[i]);
            if (types && types[0] == '@') method_setImplementation(ml[i], (IMP)ret_udid);
        }
    }
    free(ml);
}

static IMP o_confirm = NULL, o_showErr = NULL, o_isCand = NULL;
static void confirm_repl(id self, SEL _cmd) {
    if (o_confirm) ((void(*)(id,SEL))o_confirm)(self, _cmd);
}
static void showErr_repl(id self, SEL _cmd, id msg) {
    tlog([NSString stringWithFormat:@"SHOWERR swallowed: %@", msg]);
}
static BOOL isCand_repl(id self, SEL _cmd, id arg) {
    return YES;
}

static void install_license_hooks(void) {
    Class vc = objc_getClass("r8W4jQ");
    if (!vc) return;
    Method m;
    m = class_getInstanceMethod(vc, sel_registerName("confirmTapped"));
    if (m && !o_confirm) o_confirm = method_setImplementation(m, (IMP)confirm_repl);
    m = class_getInstanceMethod(vc, sel_registerName("showErrorMessage:"));
    if (m && !o_showErr) o_showErr = method_setImplementation(m, (IMP)showErr_repl);
    m = class_getInstanceMethod(vc, sel_registerName("isCandidateLocallyValid:"));
    if (m && !o_isCand) o_isCand = method_setImplementation(m, (IMP)isCand_repl);
    m = class_getInstanceMethod(vc, sel_registerName("udid"));
    if (m && !o_udid) o_udid = method_setImplementation(m, (IMP)udid_repl);
    m = class_getInstanceMethod(vc, sel_registerName("deviceModel"));
    if (m && !o_model) o_model = method_setImplementation(m, (IMP)model_repl);
    m = class_getInstanceMethod(vc, sel_registerName("key"));
    if (m && !o_key) o_key = method_setImplementation(m, (IMP)key_repl);
    swizzle_getters("r8W4jQ");
    swizzle_getters("r8W3jQ");
    swizzle_fcuuid();
}

static void install_fakes(void) {
    Class ud = objc_getClass("NSUserDefaults");
    if (ud) {
        Method m;
        m = class_getInstanceMethod(ud, sel_registerName("objectForKey:"));
        if (m && !o_ud_obj) o_ud_obj = method_setImplementation(m, (IMP)ud_obj_repl);
        m = class_getInstanceMethod(ud, sel_registerName("stringForKey:"));
        if (m && !o_ud_str) o_ud_str = method_setImplementation(m, (IMP)ud_str_repl);
        m = class_getInstanceMethod(ud, sel_registerName("boolForKey:"));
        if (m && !o_ud_bool) o_ud_bool = method_setImplementation(m, (IMP)ud_bool_repl);
    }
    Class kc = objc_getClass("UICKeyChainStore");
    if (kc) {
        Method m = class_getInstanceMethod(kc, sel_registerName("stringForKey:"));
        if (m && !o_kc_str) o_kc_str = method_setImplementation(m, (IMP)kc_str_repl);
    }
}

__attribute__((constructor)) static void init_dylib(void) {
    prepare_sigs();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        tlog(@"ioszoonmenu v42 loaded");
        struct rebinding r[] = { { "CCHmac", (void *)repl_CCHmac, (void **)&orig_CCHmac } };
        rebind_symbols(r, 1);
        Class jc = objc_getClass("NSJSONSerialization");
        if (jc) {
            Method m = class_getClassMethod(jc, sel_registerName("JSONObjectWithData:options:error:"));
            if (m) o_json = method_setImplementation(m, (IMP)json_repl);
        }
        Class ns = objc_getClass("NSURLSession");
        if (ns) {
            Method m1 = class_getInstanceMethod(ns, sel_registerName("dataTaskWithRequest:completionHandler:"));
            if (m1) o_dt_req_cb = method_setImplementation(m1, (IMP)dt_req_cb);
            Method m2 = class_getInstanceMethod(ns, sel_registerName("dataTaskWithURL:completionHandler:"));
            if (m2) o_dt_url_cb = method_setImplementation(m2, (IMP)dt_url_cb);
        }
        Class app = objc_getClass("UIApplication");
        if (app) {
            Method mo = class_getInstanceMethod(app, sel_registerName("openURL:options:completionHandler:"));
            if (mo) o_openurl = method_setImplementation(mo, (IMP)openurl_repl);
        }
        install_license_hooks();
        install_fakes();
        tlog(@"v42 hooks installed");
    });
}
