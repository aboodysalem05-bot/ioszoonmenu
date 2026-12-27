#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <stdio.h>
#import <string.h>
#include <CommonCrypto/CommonHMAC.h>
#include "fishhook.h"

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

static void log_callstack(const char *tag) {
    @try {
        NSArray *cs = [NSThread callStackSymbols];
        NSUInteger lim = cs.count > 25 ? 25 : cs.count;
        for (NSUInteger i = 0; i < lim; i++)
            tlog([NSString stringWithFormat:@"  %s[%lu] %@", tag, (unsigned long)i, cs[i]]);
    } @catch(id e) {}
}

static BOOL looks_like_toast(NSString *t) {
    if (!t || t.length == 0) return NO;
    return ([t rangeOfString:@"Device setup"].location != NSNotFound) ||
           ([t rangeOfString:@"Complete device"].location != NSNotFound);
}

static IMP o_lbl_text = NULL, o_lbl_attr = NULL, o_tv_text = NULL, o_ctl_str = NULL;
static void lbl_setText(id self, SEL _cmd, id t) {
    @try { if ([t isKindOfClass:[NSString class]] && looks_like_toast(t)) {
        tlog([NSString stringWithFormat:@"TOAST-LBL: %@", t]); log_callstack("LBL"); } } @catch(id e) {}
    if (o_lbl_text) ((void(*)(id,SEL,id))o_lbl_text)(self, _cmd, t);
}
static void lbl_setAttr(id self, SEL _cmd, id a) {
    @try { if ([a isKindOfClass:[NSAttributedString class]] && looks_like_toast([(NSAttributedString *)a string])) {
        tlog([NSString stringWithFormat:@"TOAST-LBLATTR: %@", [(NSAttributedString *)a string]]); log_callstack("LBLATTR"); } } @catch(id e) {}
    if (o_lbl_attr) ((void(*)(id,SEL,id))o_lbl_attr)(self, _cmd, a);
}
static void tv_setText(id self, SEL _cmd, id t) {
    @try { if ([t isKindOfClass:[NSString class]] && looks_like_toast(t)) {
        tlog([NSString stringWithFormat:@"TOAST-TV: %@", t]); log_callstack("TV"); } } @catch(id e) {}
    if (o_tv_text) ((void(*)(id,SEL,id))o_tv_text)(self, _cmd, t);
}
static void ctl_setString(id self, SEL _cmd, id t) {
    @try { if ([t isKindOfClass:[NSString class]] && looks_like_toast(t)) {
        tlog([NSString stringWithFormat:@"TOAST-CTL: %@", t]); log_callstack("CTL"); } } @catch(id e) {}
    if (o_ctl_str) ((void(*)(id,SEL,id))o_ctl_str)(self, _cmd, t);
}

static void *(*orig_CTLine)(void *);
static void *repl_CTLine(void *attr) {
    @try {
        NSString *s = [(__bridge NSAttributedString *)attr string];
        if (looks_like_toast(s)) { tlog([NSString stringWithFormat:@"TOAST-CTLINE: %@", s]); log_callstack("CTLINE"); }
    } @catch(id e) {}
    return orig_CTLine ? orig_CTLine(attr) : NULL;
}
static void *(*orig_CTFrame)(void *);
static void *repl_CTFrame(void *attr) {
    @try {
        NSString *s = [(__bridge NSAttributedString *)attr string];
        if (looks_like_toast(s)) { tlog([NSString stringWithFormat:@"TOAST-CTFRAME: %@", s]); log_callstack("CTFRAME"); }
    } @catch(id e) {}
    return orig_CTFrame ? orig_CTFrame(attr) : NULL;
}

static NSString *const kFakeUDID  = @"00008110-001A2B3C4D5E6F70";
static NSString *const kFakeModel = @"iPhone14,2";
static NSString *const kFakeKey   = @"ZOON11HWFHFT06QJ36";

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
static int g_hmacLogs = 0;
static void repl_CCHmac(CCHmacAlgorithm algo, const void *key, size_t keyLen, const void *data, size_t dataLen, void *macOut) {
    if (orig_CCHmac) orig_CCHmac(algo, key, keyLen, data, dataLen, macOut);
    @try {
        if (!g_sigReady) prepare_sigs();
        if (!data || !macOut) return;
        if (g_hmacLogs < 20) {
            g_hmacLogs++;
            size_t n = dataLen > 80 ? 80 : dataLen;
            char tmp[81]; memcpy(tmp, data, n); tmp[n] = 0;
            for (size_t i = 0; i < n; i++) if (tmp[i] < 32 || tmp[i] > 126) tmp[i] = '.';
            tlog([NSString stringWithFormat:@"hmac#%d len=%zu data=%s", g_hmacLogs, dataLen, tmp]);
        }
        int isSrv = (dataLen > 3 && memcmp(data, "ok|", 3) == 0) ||
                    (dataLen > 6 && memcmp(data, "error|", 6) == 0) ||
                    (mem_find(data, dataLen, "srv_sig", 7) != NULL);
        int isRes = (mem_find(data, dataLen, "GUObjectArray", 13) != NULL) ||
                    (mem_find(data, dataLen, "resources_sig", 13) != NULL);
        if (isSrv) { memcpy(macOut, g_srvSig, 32); }
        else if (isRes) { memcpy(macOut, g_resSig, 32); }
    } @catch(id e) {}
}

static IMP o_json = NULL;
static NSDictionary *g_cached = nil;
static id json_repl(id self, SEL _cmd, NSData *data, NSJSONReadingOptions opt, NSError **err);

static NSDictionary *load_cached(void) {
    if (g_cached) return g_cached;
    if (!o_json) return nil;
    NSData *cdata = [kExactJSON dataUsingEncoding:NSUTF8StringEncoding];
    NSError *cerr = nil;
    id cd = ((id(*)(id, SEL, id, NSInteger, id *))o_json)(
        [NSJSONSerialization class], @selector(JSONObjectWithData:options:error:),
        cdata, 0, (id *)&cerr);
    if ([cd isKindOfClass:[NSDictionary class]]) { g_cached = (NSDictionary *)cd; return g_cached; }
    return nil;
}

static id json_repl(id self, SEL _cmd, NSData *data, NSJSONReadingOptions opt, NSError **err) {
    id res = ((id(*)(id, SEL, id, NSInteger, id *))o_json)(self, _cmd, data, (NSInteger)opt, (id *)err);
    @try {
        if ([res isKindOfClass:[NSDictionary class]]) {
            NSDictionary *d = (NSDictionary *)res;
            if (d[@"srv_sig"] != nil || d[@"debname"] != nil || d[@"login_text"] != nil) {
                tlog(@"json hit");
                NSDictionary *cached = load_cached();
                if (cached) { return cached; }
            }
        }
    } @catch(id e) {}
    return res;
}

static NSHTTPURLResponse *fake_200(NSURL *url) {
    return [[NSHTTPURLResponse alloc] initWithURL:url statusCode:200 HTTPVersion:@"HTTP/1.1"
                                    headerFields:@{@"Content-Type":@"application/json"}];
}
static NSData *json_for_url(NSURL *url) {
    NSString *u = url.absoluteString ?: @"";
    if ([u rangeOfString:@"udid" options:NSCaseInsensitiveSearch].location != NSNotFound) {
        NSString *js = [NSString stringWithFormat:@"{\"udid\":\"%@\",%@", kFakeUDID, [kExactJSON substringFromIndex:1]];
        return [js dataUsingEncoding:NSUTF8StringEncoding];
    }
    return [kExactJSON dataUsingEncoding:NSUTF8StringEncoding];
}
static void simulate_callback(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        NSDictionary *info = [[NSBundle mainBundle] infoDictionary];
        NSArray *types = info[@"CFBundleURLTypes"];
        NSString *scheme = nil;
        for (NSDictionary *t in types) {
            NSArray *arr = t[@"CFBundleURLSchemes"];
            if (arr.count) { scheme = arr[0]; break; }
        }
        if (!scheme) return;
        NSString *s = [NSString stringWithFormat:@"%@://udid?udid=%@&deviceModel=%@&key=%@", scheme, kFakeUDID, kFakeModel, kFakeKey];
        NSURL *cb = [NSURL URLWithString:s];
        id del = [UIApplication sharedApplication].delegate;
        SEL sel1 = @selector(application:openURL:options:);
        if ([del respondsToSelector:sel1]) {
            ((void(*)(id,SEL,id,id,id))objc_msgSend)(del, sel1, [UIApplication sharedApplication], cb, @{});
            tlog(@"simulated callback");
        } else {
            SEL sel2 = @selector(application:openURL:);
            if ([del respondsToSelector:sel2]) {
                ((BOOL(*)(id,SEL,id,id))objc_msgSend)(del, sel2, [UIApplication sharedApplication], cb);
                tlog(@"simulated callback old");
            }
        }
    });
}

static IMP o_dt_req_cb = NULL, o_dt_url_cb = NULL;
static id dt_req_cb(id self, SEL _cmd, NSURLRequest *req, void (^cb)(NSData*, NSURLResponse*, NSError*)) {
    NSString *u = req.URL.absoluteString ?: @"";
    if ([u rangeOfString:@"ioszoon.com"].location != NSNotFound) {
        tlog([NSString stringWithFormat:@"intercept req: %@", u]);
        NSData *cached = json_for_url(req.URL);
        NSHTTPURLResponse *resp = fake_200(req.URL);
        dispatch_async(dispatch_get_main_queue(), ^{ if (cb) cb(cached, resp, nil); });
        if ([u rangeOfString:@"udid" options:NSCaseInsensitiveSearch].location != NSNotFound) simulate_callback();
        void (^noop)(NSData*, NSURLResponse*, NSError*) = ^(NSData*d, NSURLResponse*r, NSError*e){};
        return ((id(*)(id,SEL,id,id))o_dt_req_cb)(self, _cmd, req, noop);
    }
    return ((id(*)(id,SEL,id,id))o_dt_req_cb)(self, _cmd, req, cb);
}
static id dt_url_cb(id self, SEL _cmd, NSURL *url, void (^cb)(NSData*, NSURLResponse*, NSError*)) {
    NSString *u = url.absoluteString ?: @"";
    if ([u rangeOfString:@"ioszoon.com"].location != NSNotFound) {
        tlog([NSString stringWithFormat:@"intercept url: %@", u]);
        NSData *cached = json_for_url(url);
        NSHTTPURLResponse *resp = fake_200(url);
        dispatch_async(dispatch_get_main_queue(), ^{ if (cb) cb(cached, resp, nil); });
        if ([u rangeOfString:@"udid" options:NSCaseInsensitiveSearch].location != NSNotFound) simulate_callback();
        void (^noop)(NSData*, NSURLResponse*, NSError*) = ^(NSData*d, NSURLResponse*r, NSError*e){};
        return ((id(*)(id,SEL,id,id))o_dt_url_cb)(self, _cmd, url, noop);
    }
    return ((id(*)(id,SEL,id,id))o_dt_url_cb)(self, _cmd, url, cb);
}

static IMP o_openurl_opts = NULL, o_openurl_old = NULL, o_safari_init = NULL, o_wk_load = NULL;
static void openurl_opts_repl(id self, SEL _cmd, NSURL *url, id options, void (^completion)(BOOL)) {
    NSString *u = url.absoluteString ?: @"";
    if ([u rangeOfString:@"ioszoon"].location != NSNotFound) {
        tlog([NSString stringWithFormat:@"openURL(opts): %@", u]);
        if (completion) completion(YES);
        simulate_callback();
        return;
    }
    ((void(*)(id,SEL,id,id,id))o_openurl_opts)(self, _cmd, url, options, completion);
}
static BOOL openurl_old_repl(id self, SEL _cmd, NSURL *url) {
    NSString *u = url.absoluteString ?: @"";
    if ([u rangeOfString:@"ioszoon"].location != NSNotFound) {
        tlog([NSString stringWithFormat:@"openURL(old): %@", u]);
        simulate_callback();
        return YES;
    }
    return ((BOOL(*)(id,SEL,id))o_openurl_old)(self, _cmd, url);
}
static id safari_init_repl(id self, SEL _cmd, NSURL *url) {
    NSString *u = url.absoluteString ?: @"";
    if ([u rangeOfString:@"ioszoon"].location != NSNotFound) {
        tlog(@"SFSafari intercepted"); simulate_callback();
        return ((id(*)(id,SEL,id))o_safari_init)(self, _cmd, [NSURL URLWithString:@"about:blank"]);
    }
    return ((id(*)(id,SEL,id))o_safari_init)(self, _cmd, url);
}
static id wk_load_repl(id self, SEL _cmd, NSURLRequest *req) {
    NSString *u = req.URL.absoluteString ?: @"";
    if ([u rangeOfString:@"ioszoon"].location != NSNotFound) {
        tlog(@"WKWebView intercepted"); simulate_callback(); return nil;
    }
    return ((id(*)(id,SEL,id))o_wk_load)(self, _cmd, req);
}

static id ret_udid(id self, SEL _cmd) { return kFakeUDID; }
static id ret_model(id self, SEL _cmd) { return kFakeModel; }
static id ret_key(id self, SEL _cmd) { return kFakeKey; }
static IMP o_udid = NULL, o_model = NULL, o_key = NULL;
static id udid_repl(id self, SEL _cmd) { return kFakeUDID; }
static id model_repl(id self, SEL _cmd) { return kFakeModel; }
static id key_repl(id self, SEL _cmd) { return kFakeKey; }

static IMP o_ud_obj = NULL, o_ud_str = NULL, o_ud_bool = NULL;
static id ud_obj_repl(id self, SEL _cmd, id key) {
    NSString *k = [key isKindOfClass:[NSString class]] ? (NSString *)key : @"";
    NSString *low = [k lowercaseString];
    if ([low rangeOfString:@"udid"].location != NSNotFound) return kFakeUDID;
    if ([low rangeOfString:@"model"].location != NSNotFound) return kFakeModel;
    if ([low rangeOfString:@"key"].location != NSNotFound) return kFakeKey;
    return ((id(*)(id,SEL,id))o_ud_obj)(self, _cmd, key);
}
static id ud_str_repl(id self, SEL _cmd, id key) {
    NSString *k = [key isKindOfClass:[NSString class]] ? (NSString *)key : @"";
    NSString *low = [k lowercaseString];
    if ([low rangeOfString:@"udid"].location != NSNotFound) return kFakeUDID;
    if ([low rangeOfString:@"model"].location != NSNotFound) return kFakeModel;
    if ([low rangeOfString:@"key"].location != NSNotFound) return kFakeKey;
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
    if ([low rangeOfString:@"udid"].location != NSNotFound) return kFakeUDID;
    if ([low rangeOfString:@"model"].location != NSNotFound) return kFakeModel;
    if ([low rangeOfString:@"key"].location != NSNotFound) return kFakeKey;
    return ((id(*)(id,SEL,id))o_kc_str)(self, _cmd, key);
}
static IMP o_idfv = NULL;
static NSUUID *g_fakeUUID = nil;
static id idfv_repl(id self, SEL _cmd) {
    if (!g_fakeUUID) g_fakeUUID = [[NSUUID alloc] initWithUUIDString:@"11111111-2222-3333-4444-555555555555"];
    return g_fakeUUID;
}

static void swizzle_getters(const char *clsName) {
    Class c = objc_getClass(clsName);
    if (!c) return;
    unsigned int n = 0;
    Method *list = class_copyMethodList(c, &n);
    if (!list) return;
    for (unsigned i = 0; i < n; i++) {
        SEL s = method_getName(list[i]);
        const char *nm = sel_getName(s);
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

static void install_fakes(void) {
    Class vc = objc_getClass("r8W4jQ");
    if (vc) {
        Method m;
        m = class_getInstanceMethod(vc, sel_registerName("udid"));
        if (m && !o_udid) o_udid = method_setImplementation(m, (IMP)udid_repl);
        m = class_getInstanceMethod(vc, sel_registerName("deviceModel"));
        if (m && !o_model) o_model = method_setImplementation(m, (IMP)model_repl);
        m = class_getInstanceMethod(vc, sel_registerName("key"));
        if (m && !o_key) o_key = method_setImplementation(m, (IMP)key_repl);
    }
    swizzle_getters("r8W4jQ");
    swizzle_getters("r8W3jQ");
    swizzle_fcuuid();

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
    Class dev = objc_getClass("UIDevice");
    if (dev) {
        Method m = class_getInstanceMethod(dev, sel_registerName("identifierForVendor"));
        if (m && !o_idfv) o_idfv = method_setImplementation(m, (IMP)idfv_repl);
    }
}

static void dump_view(UIView *v, int depth) {
    if (depth > 10) return;
    @try {
        NSString *cls = NSStringFromClass([v class]);
        NSString *txt = nil;
        if ([v isKindOfClass:[UILabel class]]) txt = [(UILabel *)v text];
        else if ([v isKindOfClass:[UITextView class]]) txt = [(UITextView *)v text];
        if (txt.length > 0) tlog([NSString stringWithFormat:@"VIEW d=%d %@ : %@", depth, cls, txt]);
        for (UIView *s in v.subviews) dump_view(s, depth+1);
    } @catch(id e) {}
}
static void dump_windows(void) {
    @try {
        for (UIWindow *w in [UIApplication sharedApplication].windows) {
            tlog([NSString stringWithFormat:@"=== WINDOW %@", NSStringFromClass([w class])]);
            dump_view(w, 0);
        }
    } @catch(id e) {}
}

static void write_defaults(void) {
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    for (NSString *k in @[@"udid",@"UDID",@"deviceUDID",@"user_udid",@"savedUDID",@"device_id"])
        [ud setObject:kFakeUDID forKey:k];
    for (NSString *k in @[@"deviceModel",@"device_model",@"model"])
        [ud setObject:kFakeModel forKey:k];
    for (NSString *k in @[@"key",@"savedKey",@"licenseKey"])
        [ud setObject:kFakeKey forKey:k];
    for (NSString *k in @[@"setup_done",@"device_setup",@"registered",@"activated",@"isSetup",@"isRegistered",@"udid_saved"])
        [ud setBool:YES forKey:k];
    [ud synchronize];
}

__attribute__((constructor)) static void init_dylib(void) {
    prepare_sigs();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        tlog(@"ioszoonmenu v24 loaded");
        write_defaults();

        struct rebinding r[] = {
            { "CCHmac", (void *)repl_CCHmac, (void **)&orig_CCHmac },
            { "CTLineCreateWithAttributedString", (void *)repl_CTLine, (void **)&orig_CTLine },
            { "CTFramesetterCreateWithAttributedString", (void *)repl_CTFrame, (void **)&orig_CTFrame },
        };
        rebind_symbols(r, 3);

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
            if (mo) o_openurl_opts = method_setImplementation(mo, (IMP)openurl_opts_repl);
            Method mo2 = class_getInstanceMethod(app, sel_registerName("openURL:"));
            if (mo2) o_openurl_old = method_setImplementation(mo2, (IMP)openurl_old_repl);
        }
        Class sf = objc_getClass("SFSafariViewController");
        if (sf) {
            Method ms = class_getInstanceMethod(sf, sel_registerName("initWithURL:"));
            if (ms) o_safari_init = method_setImplementation(ms, (IMP)safari_init_repl);
        }
        Class wk = objc_getClass("WKWebView");
        if (wk) {
            Method mw = class_getInstanceMethod(wk, sel_registerName("loadRequest:"));
            if (mw) o_wk_load = method_setImplementation(mw, (IMP)wk_load_repl);
        }

        Class lbl = objc_getClass("UILabel");
        if (lbl) {
            Method m = class_getInstanceMethod(lbl, sel_registerName("setText:"));
            if (m && !o_lbl_text) o_lbl_text = method_setImplementation(m, (IMP)lbl_setText);
            Method m2 = class_getInstanceMethod(lbl, sel_registerName("setAttributedText:"));
            if (m2 && !o_lbl_attr) o_lbl_attr = method_setImplementation(m2, (IMP)lbl_setAttr);
        }
        Class tv = objc_getClass("UITextView");
        if (tv) {
            Method m = class_getInstanceMethod(tv, sel_registerName("setText:"));
            if (m && !o_tv_text) o_tv_text = method_setImplementation(m, (IMP)tv_setText);
        }
        Class ctl = objc_getClass("CATextLayer");
        if (ctl) {
            Method m = class_getInstanceMethod(ctl, sel_registerName("setString:"));
            if (m && !o_ctl_str) o_ctl_str = method_setImplementation(m, (IMP)ctl_setString);
        }

        install_fakes();
        tlog(@"hooks installed");

        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{ dump_windows(); });
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(8 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{ dump_windows(); });
    });
}
