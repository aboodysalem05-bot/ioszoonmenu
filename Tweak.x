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

static NSString *hexstr(const unsigned char *b, size_t n) {
    NSMutableString *s = [NSMutableString stringWithCapacity:n*2];
    for (size_t i = 0; i < n; i++) [s appendFormat:@"%02x", b[i]];
    return s;
}

static unsigned char g_realSig[32];
static int g_sigReady = 0;

static void prepare_sig(void) {
    if (g_sigReady) return;
    const char *hex = "825ebcdfc043920c73a9f87a42a755e002801ade6d0e740b479824e15a7e5dba";
    for (int i = 0; i < 32; i++) {
        unsigned int b;
        sscanf(hex + i*2, "%2x", &b);
        g_realSig[i] = (unsigned char)b;
    }
    g_sigReady = 1;
}

static void (*orig_CCHmac)(CCHmacAlgorithm, const void *, size_t, const void *, size_t, void *);
static int g_hmacLogs = 0;

static void repl_CCHmac(CCHmacAlgorithm algo, const void *key, size_t keyLen, const void *data, size_t dataLen, void *macOut) {
    if (orig_CCHmac) orig_CCHmac(algo, key, keyLen, data, dataLen, macOut);
    @try {
        if (!g_sigReady) prepare_sig();
        if (g_hmacLogs < 30) {
            g_hmacLogs++;
            NSString *ks = hexstr((const unsigned char *)key, keyLen > 32 ? 32 : keyLen);
            NSString *ds = @"";
            if (dataLen > 0) {
                ds = [[NSString alloc] initWithBytes:data length:dataLen > 120 ? 120 : dataLen encoding:NSUTF8StringEncoding] ?: @"(bin)";
            }
            NSString *os = hexstr((const unsigned char *)macOut, 32);
            tlog([NSString stringWithFormat:@"hmac#%d algo=%d klen=%zu key=%@ data=%@ out=%@",
                g_hmacLogs, (int)algo, keyLen, ks, ds, os]);
        }
        const char *ds = (const char *)data;
        int isResp = (dataLen > 3 && memcmp(ds, "ok|", 3) == 0) || (dataLen > 6 && memcmp(ds, "error|", 6) == 0);
        if (isResp && macOut) {
            memcpy(macOut, g_realSig, 32);
            tlog(@"[HMAC] overwritten");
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
        @"\"expire_full_date\":\"Saturday, 31/12/2099 23:59:59\","
        @"\"expire_ts\":4070908800,"
        @"\"ip_address\":\"2a02:6b6f:e110:df00:f89a:de41:2cae:4d60\","
        @"\"key\":\"ZOON11HWFHFT06QJ36\","
        @"\"login_text\":\"\\u062a\\u0633\\u062c\\u064a\\u0644 \\u0627\\u0644\\u062f\\u062e\\u0648\\u0644\","
        @"\"max0\":\"a79be9d173cd049355afc6cc0a0a44f34a0b9fc8\","
        @"\"max0100\":\"max0max0\","
        @"\"messenger\":\"Hello! Login successful.\","
        @"\"remaining_hours\":99999,"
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
            if (d[@"srv_sig"] != nil) {
                tlog([NSString stringWithFormat:@"json srv_sig keys=%lu", (unsigned long)d.count]);
                NSDictionary *cached = load_cached();
                if (cached) { tlog(@"json substituted"); return cached; }
            }
        }
    } @catch(id e) { tlog([NSString stringWithFormat:@"json err %@", e]); }
    return res;
}

static void install_json_hook(void) {
    if (o_json) return;
    Class jc = objc_getClass("NSJSONSerialization");
    if (!jc) { tlog(@"no NSJSONSerialization"); return; }
    Method m = class_getClassMethod(jc, sel_registerName("JSONObjectWithData:options:error:"));
    if (!m) { tlog(@"no json method"); return; }
    o_json = method_setImplementation(m, (IMP)json_repl);
    tlog(@"json hook installed");
}

__attribute__((constructor)) static void init_dylib(void) {
    prepare_sig();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        tlog(@"ioszoonmenu v7 loaded");
        struct rebinding r[] = { { "CCHmac", (void *)repl_CCHmac, (void **)&orig_CCHmac } };
        rebind_symbols(r, 1);
        tlog(@"cchmac hooked");
        install_json_hook();
    });
}
