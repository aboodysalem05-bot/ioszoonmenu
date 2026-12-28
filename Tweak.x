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
static NSString *g_lastUdidSig = nil;
static int g_toastHits = 0;

static BOOL looks_like_toast(NSString *t) {
    if (!t || t.length == 0) return NO;
    return ([t rangeOfString:@"Device setup"].location != NSNotFound) ||
           ([t rangeOfString:@"Complete device"].location != NSNotFound);
}
static IMP o_lbl_text = NULL;
static void lbl_setText(id self, SEL _cmd, id t) {
    @try {
        if ([t isKindOfClass:[NSString class]] && looks_like_toast(t) && g_toastHits < 3) {
            g_toastHits++;
            tlog([NSString stringWithFormat:@"TOAST-LBL %@", t]);
        }
    } @catch(id e) {}
    if (o_lbl_text) ((void(*)(id,SEL,id))o_lbl_text)(self, _cmd, t);
}

static NSString *const kFakeKey = @"ZOON11HWFHFT06QJ36";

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

static void capture_udid_from_hmac(const void *data, size_t len) {
    if (len < 12) return;
    const char *s = (const char *)data;
    if (memcmp(s, "get_udid|", 9) != 0) return;
    size_t i = 9, j = i;
    while (j < len && s[j] != '|' && s[j] != 0) j++;
    if (j > i && j <= 80) {
        NSString *u = [[NSString alloc] initWithBytes:s + i length:j - i encoding:NSUTF8StringEncoding];
        if (u.length > 0) { g_appUDID = u; tlog([NSString stringWithFormat:@"captured-udid %@", u]); }
    }
}
static void capture_sig_from_url(NSString *u) {
    @try {
        NSRange r = [u rangeOfString:@"sig="];
        if (r.location != NSNotFound) {
            NSString *rest = [u substringFromIndex:r.location + 4];
            NSRange amp = [rest rangeOfString:@"&"];
            if (amp.location != NSNotFound) rest = [rest substringToIndex:amp.location];
            if (rest.length > 8) g_lastUdidSig = rest;
        }
    } @catch(id e) {}
}

static void (*orig_CCHmac)(CCHmacAlgorithm, const void *, size_t, const void *, size_t, void *);
static int g_hmacLogs = 0;
static void repl_CCHmac(CCHmacAlgorithm algo, const void *key, size_t keyLen, const void *data, size_t dataLen, void *macOut) {
    if (orig_CCHmac) orig_CCHmac(algo, key, keyLen, data, dataLen, macOut);
    @try {
        if (!g_sigReady) prepare_sigs();
        if (!data || !macOut) return;
        capture_udid_from_hmac(data, dataLen);
        if (g_hmacLogs < 12) {
            g_hmacLogs++;
            size_t n = dataLen > 60 ? 60 : dataLen;
            char tmp[61]; memcpy(tmp, data, n); tmp[n] = 0;
            for (size_t i = 0; i < n; i++) if (tmp[i] < 32 || tmp[i] > 126) tmp[i] = '.';
            tlog([NSString stringWithFormat:@"hmac#%d len=%zu data=%s", g_hmacLogs, dataLen, tmp]);
        }
        int isSrv = (dataLen > 3 && memcmp(data, "ok|", 3) == 0) ||
                    (dataLen > 6 && memcmp(data, "error|", 6) == 0) ||
                    (mem_find(data, dataLen, "srv_sig", 7) != NULL);
        int isRes = (mem_find(data, dataLen, "GUObjectArray", 13) != NULL) ||
                    (mem_find(data, dataLen, "resources_sig", 13) != NULL);
        if (isSrv) memcpy(macOut, g_srvSig, 32);
        else if (isRes) memcpy(macOut, g_resSig, 32);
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
                tlog(@"json hit");
                NSDictionary *cached = load_cached();
                if (cached) return cached;
            }
        }
    } @catch(id e) {}
    return res;
}

static NSHTTPURLResponse *fake_200(NSURL *url) {
    return [[NSHTTPURLResponse alloc] initWithURL:url statusCode:200 HTTPVersion:@"HTTP/1.1" headerFields:@{@"Content-Type":@"application/json"}];
}
static NSString *real_model_str(void) {
    @try { return [[UIDevice currentDevice] model] ?: @"iPad"; } @catch(id e) { return @"iPad"; }
}
static NSData *get_udid_json(void) {
    NSString *u = g_appUDID ?: @"73BD8DF-5552-42D2-BDF2-7BECD3488F3D";
    NSString *sig = g_lastUdidSig ?: @"";
    NSString *realModel = real_model_str();
    NSString *base = [kExactJSON stringByReplacingOccurrencesOfString:@"\"device_name\":\"iPad\"" withString:[NSString stringWithFormat:@"\"device_name\":\"%@\"", realModel]];
    NSString *js = [NSString stringWithFormat:@"{\"udid\":\"%@\",\"sig\":\"%@\",\"status\":\"success\",\"registered\":true,\"activated\":true,\"deviceModel\":\"%@\",\"key\":\"%@\",%@",
                     u, sig, realModel, kFakeKey, [base substringFromIndex:1]];
    return [js dataUsingEncoding:NSUTF8StringEncoding];
}

static NSString *detect_scheme(void) {
    @try {
        NSDictionary *info = [[NSBundle mainBundle] infoDictionary];
        NSArray *types = info[@"CFBundleURLTypes"];
        for (NSDictionary *t in types) {
            NSArray *arr = t[@"CFBundleURLSchemes"];
            if (arr.count) return arr[0];
        }
    } @catch(id e) {}
    return @"ioszoon";
}

static IMP o_openurl_opts = NULL, o_openurl_old = NULL;

static id create_url_context(NSURL *url) {
    Class ctxClass = objc_getClass("UIOpenURLContext");
    if (!ctxClass) return nil;
    id ctx = class_createInstance(ctxClass, 0);
    if (!ctx) return nil;
    Ivar iv = class_getInstanceVariable(ctxClass, "_URL");
    if (!iv) iv = class_getInstanceVariable(ctxClass, "_url");
    if (iv) { object_setIvar(ctx, iv, url); return ctx; }
    @try { [ctx setValue:url forKey:@"URL"]; return ctx; } @catch(id e) {}
    return nil;
}

static void dump_scenes(void) {
    @try {
        NSSet *scenes = [UIApplication sharedApplication].connectedScenes;
        tlog([NSString stringWithFormat:@"scenes.count=%lu", (unsigned long)scenes.count]);
        for (UIScene *sc in scenes) {
            tlog([NSString stringWithFormat:@"scene cls=%@ state=%ld", NSStringFromClass([sc class]), (long)sc.activationState]);
            id sd = sc.delegate;
            if (sd) {
                tlog([NSString stringWithFormat:@"  delegate=%@", NSStringFromClass([sd class])]);
                tlog([NSString stringWithFormat:@"  r_openURLContexts=%d", [sd respondsToSelector:@selector(scene:openURLContexts:)]]);
                tlog([NSString stringWithFormat:@"  r_continueUserActivity=%d", [sd respondsToSelector:@selector(scene:continueUserActivity:)]]);
                tlog([NSString stringWithFormat:@"  r_willConnect=%d", [sd respondsToSelector:@selector(scene:willConnectToSession:options:)]]);
            } else {
                tlog(@"  delegate=nil");
            }
            UIWindow *w = nil;
            if ([sc isKindOfClass:[UIWindowScene class]]) {
                UIWindowScene *ws = (UIWindowScene *)sc;
                for (UIWindow *win in ws.windows) { w = win; break; }
                if (w) tlog([NSString stringWithFormat:@"  rootVC=%@", w.rootViewController ? NSStringFromClass([w.rootViewController class]) : @"nil"]);
            }
        }
    } @catch(id e) { tlog([NSString stringWithFormat:@"scenes err %@", e]); }
}

static void fire_callback(NSString *scheme) {
    NSString *udid = g_appUDID ?: @"73BD8DF-5552-42D2-BDF2-7BECD3488F3D";
    NSString *model = real_model_str();
    dump_scenes();

    id del = [UIApplication sharedApplication].delegate;
    tlog([NSString stringWithFormat:@"delegate=%@ r_opts=%d r_old=%d",
          del ? NSStringFromClass([del class]) : @"nil",
          [del respondsToSelector:@selector(application:openURL:options:)],
          [del respondsToSelector:@selector(application:openURL:)]]);

    NSArray *formats = @[
        [NSString stringWithFormat:@"%@://udid?udid=%@&deviceModel=%@", scheme, udid, model],
        [NSString stringWithFormat:@"%@://?udid=%@&deviceModel=%@", scheme, udid, model],
    ];

    for (NSUInteger i = 0; i < formats.count; i++) {
        NSString *s = formats[i];
        NSURL *cb = [NSURL URLWithString:s];
        tlog([NSString stringWithFormat:@"try cb[%lu]: %@", (unsigned long)i, s]);

        if (del && [del respondsToSelector:@selector(application:openURL:options:)]) {
            ((void(*)(id,SEL,id,id,id))objc_msgSend)(del, @selector(application:openURL:options:), [UIApplication sharedApplication], cb, @{});
            tlog(@"cb->AppDelegate(opts)");
            return;
        }
        if (del && [del respondsToSelector:@selector(application:openURL:)]) {
            ((BOOL(*)(id,SEL,id,id))objc_msgSend)(del, @selector(application:openURL:), [UIApplication sharedApplication], cb);
            tlog(@"cb->AppDelegate");
            return;
        }
        for (UIScene *sc in [UIApplication sharedApplication].connectedScenes) {
            id sd = sc.delegate;
            if (!sd) continue;
            if ([sd respondsToSelector:@selector(scene:openURLContexts:)]) {
                id ctx = create_url_context(cb);
                tlog([NSString stringWithFormat:@"ctx=%p", ctx]);
                if (ctx) {
                    NSSet *set = [NSSet setWithObject:ctx];
                    ((void(*)(id,SEL,id,id))objc_msgSend)(sd, @selector(scene:openURLContexts:), sc, set);
                    tlog(@"cb->SceneDelegate(openURLContexts)");
                    return;
                }
            }
        }
    }

    for (NSUInteger i = 0; i < formats.count; i++) {
        NSString *s = formats[i];
        NSURL *cb = [NSURL URLWithString:s];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)((0.3 * (i + 1)) * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            tlog([NSString stringWithFormat:@"system openURL[%lu]: %@", (unsigned long)i, s]);
            ((void(*)(id,SEL,id,id,id))o_openurl_opts)([UIApplication sharedApplication], @selector(openURL:options:completionHandler:), cb, @{}, ^(BOOL ok){ tlog([NSString stringWithFormat:@"openURL[%lu] done ok=%d", (unsigned long)i, ok]); });
        });
    }
    tlog(@"fired system openURL (fallback)");
}

static IMP o_dt_req_cb = NULL, o_dt_url_cb = NULL;
static NSData *png_1x1(void) {
    static const unsigned char png[] = {
        0x89,0x50,0x4E,0x47,0x0D,0x0A,0x1A,0x0A,0x00,0x00,0x00,0x0D,0x49,0x48,0x44,0x52,
        0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x01,0x08,0x06,0x00,0x00,0x00,0x1F,0x15,0xC4,0x89,
        0x00,0x00,0x00,0x0A,0x49,0x44,0x41,0x54,0x78,0x9C,0x63,0x00,0x01,0x00,0x00,0x05,0x00,
        0x01,0x0D,0x0A,0x2D,0xB4,0x00,0x00,0x00,0x00,0x49,0x45,0x4E,0x44,0xAE,0x42,0x60,0x82
    };
    return [NSData dataWithBytes:png length:sizeof(png)];
}
static id handle_ioszoon_req(NSURLRequest *req, void (^cb)(NSData*, NSURLResponse*, NSError*), id orig_fn, id self, SEL _cmd) {
    NSString *u = req.URL.absoluteString ?: @"";
    capture_sig_from_url(u);
    tlog([NSString stringWithFormat:@"URL: %@", u]);
    NSHTTPURLResponse *resp = fake_200(req.URL);
    if ([u rangeOfString:@"img.png"].location != NSNotFound) {
        NSData *p = png_1x1();
        dispatch_async(dispatch_get_main_queue(), ^{ if (cb) cb(p, resp, nil); });
        void (^noop)(NSData*, NSURLResponse*, NSError*) = ^(NSData*d, NSURLResponse*r, NSError*e){};
        return ((id(*)(id,SEL,id,id))orig_fn)(self, _cmd, req, noop);
    }
    if ([u rangeOfString:@"get_udid" options:NSCaseInsensitiveSearch].location != NSNotFound) {
        tlog(@"intercept get_udid");
        NSData *cached = get_udid_json();
        dispatch_async(dispatch_get_main_queue(), ^{ if (cb) cb(cached, resp, nil); });
        void (^noop)(NSData*, NSURLResponse*, NSError*) = ^(NSData*d, NSURLResponse*r, NSError*e){};
        return ((id(*)(id,SEL,id,id))orig_fn)(self, _cmd, req, noop);
    }
    tlog(@"intercept cfg");
    NSData *cached = [kExactJSON dataUsingEncoding:NSUTF8StringEncoding];
    dispatch_async(dispatch_get_main_queue(), ^{ if (cb) cb(cached, resp, nil); });
    void (^noop)(NSData*, NSURLResponse*, NSError*) = ^(NSData*d, NSURLResponse*r, NSError*e){};
    return ((id(*)(id,SEL,id,id))orig_fn)(self, _cmd, req, noop);
}
static id dt_req_cb(id self, SEL _cmd, NSURLRequest *req, void (^cb)(NSData*, NSURLResponse*, NSError*)) {
    NSString *u = req.URL.absoluteString ?: @"";
    if ([u rangeOfString:@"ioszoon.com"].location != NSNotFound) return handle_ioszoon_req(req, cb, (id)o_dt_req_cb, self, _cmd);
    return ((id(*)(id,SEL,id,id))o_dt_req_cb)(self, _cmd, req, cb);
}
static id dt_url_cb(id self, SEL _cmd, NSURL *url, void (^cb)(NSData*, NSURLResponse*, NSError*)) {
    NSString *u = url.absoluteString ?: @"";
    if ([u rangeOfString:@"ioszoon.com"].location != NSNotFound) {
        NSURLRequest *req = [NSURLRequest requestWithURL:url];
        return handle_ioszoon_req(req, cb, (id)o_dt_url_cb, self, _cmd);
    }
    return ((id(*)(id,SEL,id,id))o_dt_url_cb)(self, _cmd, url, cb);
}

static void openurl_opts_repl(id self, SEL _cmd, NSURL *url, id options, void (^completion)(BOOL)) {
    NSString *u = url.absoluteString ?: @"";
    if ([u rangeOfString:@"ioszoon"].location != NSNotFound) {
        tlog([NSString stringWithFormat:@"openURL(opts) intercepted: %@", u]);
        if ([u rangeOfString:@"udid/profile"].location != NSNotFound) {
            NSRange r = [u rangeOfString:@"openurl="];
            NSString *scheme = detect_scheme();
            if (r.location != NSNotFound) {
                NSString *rest = [u substringFromIndex:r.location + 8];
                NSRange amp = [rest rangeOfString:@"&"];
                if (amp.location != NSNotFound) rest = [rest substringToIndex:amp.location];
                NSRange col = [rest rangeOfString:@"://"];
                if (col.location != NSNotFound) scheme = [rest substringToIndex:col.location];
            }
            if (completion) completion(YES);
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                fire_callback(scheme);
            });
            return;
        }
        if (completion) completion(YES);
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{ fire_callback(nil); });
        return;
    }
    ((void(*)(id,SEL,id,id,id))o_openurl_opts)(self, _cmd, url, options, completion);
}
static BOOL openurl_old_repl(id self, SEL _cmd, NSURL *url) {
    NSString *u = url.absoluteString ?: @"";
    if ([u rangeOfString:@"ioszoon"].location != NSNotFound) {
        tlog([NSString stringWithFormat:@"openURL(old): %@", u]);
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{ fire_callback(nil); });
        return YES;
    }
    return ((BOOL(*)(id,SEL,id))o_openurl_old)(self, _cmd, url);
}

static id ret_udid(id self, SEL _cmd) { return g_appUDID ?: @"73BD8DF-5552-42D2-BDF2-7BECD3488F3D"; }
static id ret_model(id self, SEL _cmd) { return real_model_str(); }
static id ret_key(id self, SEL _cmd) { return kFakeKey; }
static IMP o_udid = NULL, o_model = NULL, o_key = NULL;
static id udid_repl(id self, SEL _cmd) { return g_appUDID ?: @"73BD8DF-5552-42D2-BDF2-7BECD3488F3D"; }
static id model_repl(id self, SEL _cmd) { return real_model_str(); }
static id key_repl(id self, SEL _cmd) { return kFakeKey; }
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
}

__attribute__((constructor)) static void init_dylib(void) {
    prepare_sigs();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        tlog(@"ioszoonmenu v34 loaded");
        tlog([NSString stringWithFormat:@"scheme detected: %@", detect_scheme()]);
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
            if (mo) o_openurl_opts = method_setImplementation(mo, (IMP)openurl_opts_repl);
            Method mo2 = class_getInstanceMethod(app, sel_registerName("openURL:"));
            if (mo2) o_openurl_old = method_setImplementation(mo2, (IMP)openurl_old_repl);
        }
        Class lbl = objc_getClass("UILabel");
        if (lbl) {
            Method m = class_getInstanceMethod(lbl, sel_registerName("setText:"));
            if (m) o_lbl_text = method_setImplementation(m, (IMP)lbl_setText);
        }
        install_fakes();
        tlog(@"hooks installed");
    });
}
