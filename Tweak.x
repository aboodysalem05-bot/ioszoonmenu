#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <sys/mman.h>
#import <unistd.h>
#import <string.h>
#import <stdio.h>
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

static uintptr_t find_base(const char *needle) {
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *n = _dyld_get_image_name(i);
        if (n && strstr(n, needle)) return (uintptr_t)_dyld_get_image_header(i);
    }
    return 0;
}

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

static void (*orig_CCHmac)(CCHmacAlgorithm, const void *, size_t, const void *, size_t, void *);
static int g_hmacLogs = 0;

static void repl_CCHmac(CCHmacAlgorithm algo, const void *key, size_t keyLen, const void *data, size_t dataLen, void *macOut) {
    if (orig_CCHmac) orig_CCHmac(algo, key, keyLen, data, dataLen, macOut);
    @try {
        if (!g_sigReady) prepare_sigs();
        if (g_hmacLogs < 30) {
            g_hmacLogs++;
            char tmp[161]; size_t n = dataLen > 160 ? 160 : dataLen;
            if (n > 0) memcpy(tmp, data, n);
            tmp[n] = 0;
            for (size_t i = 0; i < n; i++) if (tmp[i] < 32 || tmp[i] > 126) tmp[i] = '.';
            tlog([NSString stringWithFormat:@"hmac#%d algo=%d len=%zu data=%s", g_hmacLogs, (int)algo, dataLen, tmp]);
        }
        const char *ds = (const char *)data;
        int isSrv = (dataLen > 3 && memcmp(ds, "ok|", 3) == 0) || (dataLen > 6 && memcmp(ds, "error|", 6) == 0);
        int isRes = (strstr(ds, "GUObjectArray") != NULL) || (strstr(ds, "resources") != NULL);
        if (isSrv && macOut) {
            memcpy(macOut, g_srvSig, 32);
            tlog(@"[HMAC] srv_sig forced");
        } else if (isRes && macOut) {
            memcpy(macOut, g_resSig, 32);
            tlog(@"[HMAC] res_sig forced");
        }
    } @catch(id e) {}
}

static const unsigned long long kOffGUObjectArray = 0x856B898ULL;
static const unsigned long long kOffGNames        = 0x2CC2C98ULL;

static NSString *build_capture_json(void) {
    uintptr_t sbase = find_base("ShadowTrackerExtra");
    unsigned long long gu = sbase ? (unsigned long long)(sbase + kOffGUObjectArray) : 0x10aad3898ULL;
    unsigned long long gn = sbase ? (unsigned long long)(sbase + kOffGNames)        : 0x10522ac98ULL;
    tlog([NSString stringWithFormat:@"shadow=%lx gu=%llx gn=%llx", (unsigned long)sbase, gu, gn]);

    return [NSString stringWithFormat:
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
        @"}", gu, gn];
}

static IMP o_json = NULL;
static NSDictionary *g_cached = nil;

static id json_repl(id self, SEL _cmd, NSData *data, NSJSONReadingOptions opt, NSError **err);

static NSDictionary *load_cached(void) {
    if (g_cached) return g_cached;
    if (!o_json) return nil;
    NSString *js = build_capture_json();
    if (!js) return nil;
    NSData *cdata = [js dataUsingEncoding:NSUTF8StringEncoding];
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
            /* ONLY IOSZOON responses — narrow filter so PUBG's own JSON never touched */
            BOOL isZoon = (d[@"srv_sig"] != nil || d[@"debname"] != nil || d[@"login_text"] != nil);
            if (isZoon) {
                tlog([NSString stringWithFormat:@"json hit status=%@", d[@"status"]]);
                NSDictionary *cached = load_cached();
                if (cached) { tlog(@"json substituted"); return cached; }
            }
        }
    } @catch(id e) { tlog([NSString stringWithFormat:@"json err %@", e]); }
    return res;
}

__attribute__((constructor)) static void init_dylib(void) {
    prepare_sigs();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        tlog(@"ioszoonmenu v15 loaded");
        struct rebinding r[] = { { "CCHmac", (void *)repl_CCHmac, (void **)&orig_CCHmac } };
        rebind_symbols(r, 1);
        tlog(@"cchmac hooked");
        Class jc = objc_getClass("NSJSONSerialization");
        if (jc) {
            Method m = class_getClassMethod(jc, sel_registerName("JSONObjectWithData:options:error:"));
            if (m) { o_json = method_setImplementation(m, (IMP)json_repl); tlog(@"json hook installed"); }
        }
    });
}
