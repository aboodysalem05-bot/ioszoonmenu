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

static int g_toastHits = 0;

static void log_callstack(const char *tag) {
    @try {
        NSArray *cs = [NSThread callStackSymbols];
        NSUInteger lim = cs.count > 14 ? 14 : cs.count;
        for (NSUInteger i = 0; i < lim; i++) {
            NSString *line = [NSString stringWithFormat:@"  %s[%lu] %@", tag, (unsigned long)i, cs[i]];
            NSLog(@"[IOSZOON] %s", [line UTF8String]);
        }
    } @catch(id e) {}
}

static BOOL looks_like_toast(NSString *t) {
    if (!t || t.length == 0) return NO;
    return ([t rangeOfString:@"Device setup"].location != NSNotFound) ||
           ([t rangeOfString:@"Complete device"].location != NSNotFound);
}

static IMP o_lbl_text = NULL, o_lbl_attr = NULL, o_tv_text = NULL, o_alert_title = NULL, o_alert_msg = NULL;

static void lbl_setText(id self, SEL _cmd, id t) {
    @try {
        if ([t isKindOfClass:[NSString class]] && looks_like_toast(t) && g_toastHits < 4) {
            g_toastHits++;
            NSString *s = [NSString stringWithFormat:@"TOAST-LBL class=%@ text=%@", NSStringFromClass([self class]), t];
            tlog(s);
            log_callstack("LBL");
        }
    } @catch(id e) {}
    if (o_lbl_text) ((void(*)(id,SEL,id))o_lbl_text)(self, _cmd, t);
}
static void lbl_setAttr(id self, SEL _cmd, id a) {
    @try {
        if ([a isKindOfClass:[NSAttributedString class]] && looks_like_toast([(NSAttributedString *)a string]) && g_toastHits < 4) {
            g_toastHits++;
            NSString *s = [NSString stringWithFormat:@"TOAST-LBLATTR class=%@ text=%@", NSStringFromClass([self class]), [(NSAttributedString *)a string]];
            tlog(s);
            log_callstack("LBLATTR");
        }
    } @catch(id e) {}
    if (o_lbl_attr) ((void(*)(id,SEL,id))o_lbl_attr)(self, _cmd, a);
}
static void tv_setText(id self, SEL _cmd, id t) {
    @try {
        if ([t isKindOfClass:[NSString class]] && looks_like_toast(t) && g_toastHits < 4) {
            g_toastHits++;
            NSString *s = [NSString stringWithFormat:@"TOAST-TV class=%@ text=%@", NSStringFromClass([self class]), t];
            tlog(s);
            log_callstack("TV");
        }
    } @catch(id e) {}
    if (o_tv_text) ((void(*)(id,SEL,id))o_tv_text)(self, _cmd, t);
}
static void alert_setTitle(id self, SEL _cmd, id t) {
    @try {
        if ([t isKindOfClass:[NSString class]] && looks_like_toast(t) && g_toastHits < 4) {
            g_toastHits++;
            NSString *s = [NSString stringWithFormat:@"TOAST-ALERT-TITLE %@", t];
            tlog(s);
            log_callstack("ALERT");
        }
    } @catch(id e) {}
    if (o_alert_title) ((void(*)(id,SEL,id))o_alert_title)(self, _cmd, t);
}
static void alert_setMsg(id self, SEL _cmd, id t) {
    @try {
        if ([t isKindOfClass:[NSString class]] && looks_like_toast(t) && g_toastHits < 4) {
            g_toastHits++;
            NSString *s = [NSString stringWithFormat:@"TOAST-ALERT-MSG %@", t];
            tlog(s);
            log_callstack("ALERTMSG");
        }
    } @catch(id e) {}
    if (o_alert_msg) ((void(*)(id,SEL,id))o_alert_msg)(self, _cmd, t);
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
static NSData *json_for_url(NSURL *url) {
    NSString *u = url.absoluteString ?: @"";
    if ([u rangeOfString:@"udid" options:NSCaseInsensitiveSearch].location != NSNotFound) {
        NSString *js = [NSString stringWithFormat:@"{\"udid\":\"%@\",%@", kFakeUDID, [kExactJSON substringFromIndex:1]];
        return [js dataUsingEncoding:NSUTF8StringEncoding];
    }
    return [kExactJSON dataUsingEncoding:NSUTF8StringEncoding];
}

static IMP o_dt_req_cb = NULL, o_dt_url_cb = NULL;
static id dt_req_cb(id self, SEL _cmd, NSURLRequest *req, void (^cb)(NSData*, NSURLResponse*, NSError*)) {
    NSString *u = req.URL.absoluteString ?: @"";
    if ([u rangeOfString:@"ioszoon.com"].location != NSNotFound) {
        tlog([NSString stringWithFormat:@"intercept req: %@", u]);
        NSData *cached = json_for_url(req.URL);
        NSHTTPURLResponse *resp = fake_200(req.URL);
        dispatch_async(dispatch_get_main_queue(), ^{ if (cb) cb(cached, resp, nil); });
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
        void (^noop)(NSData*, NSURLResponse*, NSError*) = ^(NSData*d, NSURLResponse*r, NSError*e){};
        return ((id(*)(id,SEL,id,id))o_dt_url_cb)(self, _cmd, url, noop);
    }
    return ((id(*)(id,SEL,id,id))o_dt_url_cb)(self, _cmd, url, cb);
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
        tlog(@"ioszoonmenu v25 loaded");
        write_defaults();
        struct rebinding r[] = {
            { "CCHmac", (void *)repl_CCHmac, (void **)&orig_CCHmac },
        };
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
        Class lbl = objc_getClass("UILabel");
        if (lbl) {
            Method m = class_getInstanceMethod(lbl, sel_registerName("setText:"));
            if (m) o_lbl_text = method_setImplementation(m, (IMP)lbl_setText);
            Method m2 = class_getInstanceMethod(lbl, sel_registerName("setAttributedText:"));
            if (m2) o_lbl_attr = method_setImplementation(m2, (IMP)lbl_setAttr);
        }
        Class tv = objc_getClass("UITextView");
        if (tv) {
            Method m = class_getInstanceMethod(tv, sel_registerName("setText:"));
            if (m) o_tv_text = method_setImplementation(m, (IMP)tv_setText);
        }
        Class ac = objc_getClass("UIAlertController");
        if (ac) {
            Method m = class_getInstanceMethod(ac, sel_registerName("setTitle:"));
            if (m) o_alert_title = method_setImplementation(m, (IMP)alert_setTitle);
            Method m2 = class_getInstanceMethod(ac, sel_registerName("setMessage:"));
            if (m2) o_alert_msg = method_setImplementation(m2, (IMP)alert_setMsg);
        }
        install_fakes();
        tlog(@"hooks installed");
    });
}
