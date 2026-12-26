#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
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

static unsigned char g_srvSig[32];
static unsigned char g_resSig[32];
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
    for (size_t i = 0; i + nlen <= hlen; i++) {
        if (h[i] == needle[0] && memcmp(h + i, needle, nlen) == 0) return h + i;
    }
    return NULL;
}

static void (*orig_CCHmac)(CCHmacAlgorithm, const void *, size_t, const void *, size_t, void *);
static int g_hmacLogs = 0;

static void repl_CCHmac(CCHmacAlgorithm algo, const void *key, size_t keyLen, const void *data, size_t dataLen, void *macOut) {
    if (orig_CCHmac) orig_CCHmac(algo, key, keyLen, data, dataLen, macOut);
    @try {
        if (!g_sigReady) prepare_sigs();
        if (!data || !macOut) return;
        if (g_hmacLogs < 25) {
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
        if (isSrv) {
            memcpy(macOut, g_srvSig, 32);
            tlog(@"[HMAC] srv_sig forced");
        } else if (isRes) {
            memcpy(macOut, g_resSig, 32);
            tlog(@"[HMAC] res_sig forced");
        }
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
        [NSJSONSerialization class],
        @selector(JSONObjectWithData:options:error:),
        cdata, 0, (id *)&cerr);
    if ([cd isKindOfClass:[NSDictionary class]]) { g_cached = (NSDictionary *)cd; tlog(@"cached json loaded"); return g_cached; }
    return nil;
}

static id json_repl(id self, SEL _cmd, NSData *data, NSJSONReadingOptions opt, NSError **err) {
    id res = ((id(*)(id, SEL, id, NSInteger, id *))o_json)(self, _cmd, data, (NSInteger)opt, (id *)err);
    @try {
        if ([res isKindOfClass:[NSDictionary class]]) {
            NSDictionary *d = (NSDictionary *)res;
            if (d[@"srv_sig"] != nil || d[@"debname"] != nil || d[@"login_text"] != nil) {
                tlog([NSString stringWithFormat:@"json hit status=%@", d[@"status"]]);
                NSDictionary *cached = load_cached();
                if (cached) { tlog(@"json substituted"); return cached; }
            }
        }
    } @catch(id e) {}
    return res;
}

static NSHTTPURLResponse *fake_200(NSURL *url) {
    return [[NSHTTPURLResponse alloc] initWithURL:url statusCode:200 HTTPVersion:@"HTTP/1.1"
                                    headerFields:@{@"Content-Type":@"application/json"}];
}

static IMP o_dt_req_cb = NULL;
static id dt_req_cb(id self, SEL _cmd, NSURLRequest *req, void (^cb)(NSData*, NSURLResponse*, NSError*)) {
    NSString *u = req.URL.absoluteString ?: @"";
    if ([u rangeOfString:@"ioszoon.com/cc"].location != NSNotFound) {
        tlog(@"intercept /cc");
        NSData *cached = [kExactJSON dataUsingEncoding:NSUTF8StringEncoding];
        NSHTTPURLResponse *resp = fake_200(req.URL);
        dispatch_async(dispatch_get_main_queue(), ^{ if (cb) cb(cached, resp, nil); });
        void (^noop)(NSData*, NSURLResponse*, NSError*) = ^(NSData*d, NSURLResponse*r, NSError*e){};
        return ((id(*)(id,SEL,id,id))o_dt_req_cb)(self, _cmd, req, noop);
    }
    return ((id(*)(id,SEL,id,id))o_dt_req_cb)(self, _cmd, req, cb);
}

__attribute__((constructor)) static void init_dylib(void) {
    prepare_sigs();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        tlog(@"ioszoonmenu v19 loaded");
        struct rebinding r[] = { { "CCHmac", (void *)repl_CCHmac, (void **)&orig_CCHmac } };
        rebind_symbols(r, 1);
        tlog(@"cchmac hooked");
        Class jc = objc_getClass("NSJSONSerialization");
        if (jc) {
            Method m = class_getClassMethod(jc, sel_registerName("JSONObjectWithData:options:error:"));
            if (m) { o_json = method_setImplementation(m, (IMP)json_repl); tlog(@"json hook installed"); }
        }
        Class ns = objc_getClass("NSURLSession");
        if (ns) {
            Method m1 = class_getInstanceMethod(ns, sel_registerName("dataTaskWithRequest:completionHandler:"));
            if (m1) { o_dt_req_cb = method_setImplementation(m1, (IMP)dt_req_cb); tlog(@"hook dtReq"); }
        }
    });
}
