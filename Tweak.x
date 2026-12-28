#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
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
            if (rest.length > 8) { g_lastUdidSig = rest; }
        }
    } @catch(id e) {}
}

static NSString *hexstr(const void *buf, size_t n) {
    NSMutableString *s = [NSMutableString stringWithCapacity:n*2];
    const unsigned char *b = (const unsigned char *)buf;
    for (size_t i = 0; i < n; i++) [s appendFormat:@"%02x", b[i]];
    return s;
}

static void (*orig_CCHmac)(CCHmacAlgorithm, const void *, size_t, const void *, size_t, void *);
static int g_hmacLogs = 0;
static void repl_CCHmac(CCHmacAlgorithm algo, const void *key, size_t keyLen, const void *data, size_t dataLen, void *macOut) {
    if (orig_CCHmac) orig_CCHmac(algo, key, keyLen, data, dataLen, macOut);
    @try {
        if (!g_sigReady) prepare_sigs();
        if (!data || !macOut) return;
        capture_udid_from_hmac(data, dataLen);
        if (g_hmacLogs < 15) {
            g_hmacLogs++;
            NSString *kh = hexstr(key, keyLen > 64 ? 64 : keyLen);
            size_t n = dataLen > 60 ? 60 : dataLen;
            char tmp[61]; memcpy(tmp, data, n); tmp[n] = 0;
            for (size_t i = 0; i < n; i++) if (tmp[i] < 32 || tmp[i] > 126) tmp[i] = '.';
            NSString *oh = hexstr(macOut, 32);
            tlog([NSString stringWithFormat:@"hmac#%d algo=%d klen=%zu key=%@ data=%s out=%@",
                  g_hmacLogs, (int)algo, keyLen, kh, tmp, oh]);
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

static NSData *get_udid_json(void) {
    NSString *u = g_appUDID ?: @"73BD8DF-5552-42D2-BDF2-7BECD3488F3D";
    NSString *sig = g_lastUdidSig ?: @"";
    NSString *js = [NSString stringWithFormat:
        @"{\"udid\":\"%@\",\"sig\":\"%@\",\"status\":\"success\",\"registered\":true,\"activated\":true,\"deviceModel\":\"%@\",\"key\":\"%@\",%@",
        u, sig, kFakeModel, kFakeKey, [kExactJSON substringFromIndex:1]];
    return [js dataUsingEncoding:NSUTF8StringEncoding];
}

static IMP o_dt_req_cb = NULL, o_dt_url_cb = NULL;
static id dt_req_cb(id self, SEL _cmd, NSURLRequest *req, void (^cb)(NSData*, NSURLResponse*, NSError*)) {
    NSString *u = req.URL.absoluteString ?: @"";
    if ([u rangeOfString:@"ioszoon.com"].location != NSNotFound) {
        capture_sig_from_url(u);
        if ([u rangeOfString:@"get_udid" options:NSCaseInsensitiveSearch].location != NSNotFound) {
            tlog(@"intercept get_udid");
            NSData *cached = get_udid_json();
            NSHTTPURLResponse *resp = fake_200(req.URL);
            dispatch_async(dispatch_get_main_queue(), ^{ if (cb) cb(cached, resp, nil); });
            void (^noop)(NSData*, NSURLResponse*, NSError*) = ^(NSData*d, NSURLResponse*r, NSError*e){};
            return ((id(*)(id,SEL,id,id))o_dt_req_cb)(self, _cmd, req, noop);
        }
        if ([u rangeOfString:@"/cc"].location != NSNotFound ||
            [u rangeOfString:@"udid/profile"].location != NSNotFound) {
            tlog(@"intercept cfg");
            NSData *cached = [kExactJSON dataUsingEncoding:NSUTF8StringEncoding];
            NSHTTPURLResponse *resp = fake_200(req.URL);
            dispatch_async(dispatch_get_main_queue(), ^{ if (cb) cb(cached, resp, nil); });
            void (^noop)(NSData*, NSURLResponse*, NSError*) = ^(NSData*d, NSURLResponse*r, NSError*e){};
            return ((id(*)(id,SEL,id,id))o_dt_req_cb)(self, _cmd, req, noop);
        }
        return ((id(*)(id,SEL,id,id))o_dt_req_cb)(self, _cmd, req, cb);
    }
    return ((id(*)(id,SEL,id,id))o_dt_req_cb)(self, _cmd, req, cb);
}
static id dt_url_cb(id self, SEL _cmd, NSURL *url, void (^cb)(NSData*, NSURLResponse*, NSError*)) {
    NSString *u = url.absoluteString ?: @"";
    if ([u rangeOfString:@"ioszoon.com"].location != NSNotFound) {
        capture_sig_from_url(u);
        if ([u rangeOfString:@"get_udid" options:NSCaseInsensitiveSearch].location != NSNotFound) {
            tlog(@"intercept url get_udid");
            NSData *cached = get_udid_json();
            NSHTTPURLResponse *resp = fake_200(url);
            dispatch_async(dispatch_get_main_queue(), ^{ if (cb) cb(cached, resp, nil); });
            void (^noop)(NSData*, NSURLResponse*, NSError*) = ^(NSData*d, NSURLResponse*r, NSError*e){};
            return ((id(*)(id,SEL,id,id))o_dt_url_cb)(self, _cmd, url, noop);
        }
        if ([u rangeOfString:@"/cc"].location != NSNotFound ||
            [u rangeOfString:@"udid/profile"].location != NSNotFound) {
            tlog(@"intercept cfg url");
            NSData *cached = [kExactJSON dataUsingEncoding:NSUTF8StringEncoding];
            NSHTTPURLResponse *resp = fake_200(url);
            dispatch_async(dispatch_get_main_queue(), ^{ if (cb) cb(cached, resp, nil); });
            void (^noop)(NSData*, NSURLResponse*, NSError*) = ^(NSData*d, NSURLResponse*r, NSError*e){};
            return ((id(*)(id,SEL,id,id))o_dt_url_cb)(self, _cmd, url, noop);
        }
        return ((id(*)(id,SEL,id,id))o_dt_url_cb)(self, _cmd, url, cb);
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
}

__attribute__((constructor)) static void init_dylib(void) {
    prepare_sigs();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        tlog(@"ioszoonmenu v28 loaded");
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
        }
        install_fakes();
        tlog(@"hooks installed");
    });
}
