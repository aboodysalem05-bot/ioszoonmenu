#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <sys/mman.h>
#import <unistd.h>
#import <dlfcn.h>
#import <string.h>
#include <CommonCrypto/CommonHMAC.h>
#include "fishhook.h"
static NSString *const kLogPath = @"/var/jb/Library/MobileSubstrate/DynamicLibraries/ioszoonmenu.log";
static void tlog(NSString *s) {
    NSString *line = [s stringByAppendingString:@"\n"];
    NSFileManager *fm = [NSFileManager defaultManager];
    if (![fm fileExistsAtPath:kLogPath]) [fm createFileAtPath:kLogPath contents:nil attributes:nil];
    NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:kLogPath];
    if (!fh) return;
    @try { [fh seekToEndOfFile]; [fh writeData:[line dataUsingEncoding:NSUTF8StringEncoding]]; } @catch(id e) {}
    [fh closeFile];
}
static NSString *const kCaptureJSON =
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
static unsigned char g_realSig[32];
static int g_sigReady = 0;
static void hex_to_bytes(const char *hex, unsigned char *out, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned int b;
        sscanf(hex + i*2, "%2x", &b);
        out[i] = (unsigned char)b;
    }
}
static void prepare_sig(void) {
    if (g_sigReady) return;
    const char *hex = "825ebcdfc043920c73a9f87a42a755e002801ade6d0e740b479824e15a7e5dba";
    hex_to_bytes(hex, g_realSig, 32);
    g_sigReady = 1;
}
static void (*orig_CCHmac)(CCHmacAlgorithm, const void *, size_t, const void *, size_t, void *);
static void repl_CCHmac(CCHmacAlgorithm algo, const void *key, size_t keyLen, const void *data, size_t dataLen, void *macOut) {
    if (orig_CCHmac) orig_CCHmac(algo, key, keyLen, data, dataLen, macOut);
    @try {
        if (!g_sigReady) prepare_sig();
        const char *ds = (const char *)data;
        int isResp = (dataLen > 3 && memcmp(ds, "ok|", 3) == 0) || (dataLen > 6 && memcmp(ds, "error|", 6) == 0);
        if (isResp && macOut) {
            memcpy(macOut, g_realSig, 32);
            tlog(@"[HMAC] overwritten");
        }
    } @catch(id e) {}
}
static uintptr_t g_base = 0;
static int g_brkPatched = 0;
static uintptr_t meemo_base(void) {
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *n = _dyld_get_image_name(i);
        if (n && strstr(n, "MeemoApp.framework")) return (uintptr_t)_dyld_get_image_header(i);
    }
    return 0;
}
static void apply_brk_patch(void) {
    if (g_brkPatched || !g_base) return;
    uintptr_t addr = g_base + 0x525cc4;
    uint32_t cur = *(volatile uint32_t *)addr;
    if (cur != 0xd42aa000) { tlog([NSString stringWithFormat:@"brk mismatch %08x", cur]); return; }
    long ps = sysconf(_SC_PAGESIZE);
    uintptr_t page = addr & ~(uintptr_t)(ps - 1);
    mprotect((void *)page, ps, PROT_READ | PROT_WRITE | PROT_EXEC);
    *(volatile uint32_t *)addr = 0x14000054;
    __builtin___clear_cache((char *)addr, (char *)addr + 4);
    mprotect((void *)page, ps, PROT_READ | PROT_EXEC);
    g_brkPatched = 1;
    tlog(@"[patch] brk -> b +0x150");
}
static IMP o_c6v1 = NULL, o_f9h2 = NULL, o_json = NULL;
static NSDictionary *g_cached = nil;
static id c6v1_repl(id self, SEL _cmd, id a, id b) {
    tlog(@"[C6V1] nil");
    return nil;
}
static id f9h2_repl(id self, SEL _cmd, id a, id b, id c) {
    tlog(@"[F9H2] nil");
    return nil;
}
static NSDictionary *load_cached(void) {
    if (g_cached) return g_cached;
    NSData *data = [kCaptureJSON dataUsingEncoding:NSUTF8StringEncoding];
    NSError *err = nil;
    NSDictionary *d = [NSJSONSerialization JSONObjectWithData:data options:0 error:&err];
    if (!d) { tlog([@"cached parse err " stringByAppendingString:err.description ?: @"?"]); return nil; }
    g_cached = d;
    return d;
}
static id json_repl(id self, SEL _cmd, NSData *data, NSJSONReadingOptions opt, NSError **err) {
    id res = ((id(*)(id, SEL, id, NSInteger, id *))o_json)(self, _cmd, data, (NSInteger)opt, (id *)err);
    @try {
        if (!res) return res;
        if (![res isKindOfClass:[NSDictionary class]]) return res;
        NSDictionary *d = (NSDictionary *)res;
        if (d[@"srv_sig"] || d[@"resources"] || d[@"status"]) {
            NSDictionary *cached = load_cached();
            if (cached) {
                tlog(@"[JSON] substituted");
                return cached;
            }
        }
    } @catch(id e) {}
    return res;
}
static void install_hooks(void) {
    Class r3 = objc_getClass("r8W3jQ");
    Class r4 = objc_getClass("r8W4jQ");
    if (!r3 || !r4) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{ install_hooks(); });
        return;
    }
    if (!o_c6v1) {
        Method m = class_getInstanceMethod(r3, sel_registerName("_c6v1:k:m:"));
        if (m) { o_c6v1 = method_setImplementation(m, (IMP)c6v1_repl); tlog(@"[hook] c6v1"); }
    }
    if (!o_f9h2) {
        Method m = class_getInstanceMethod(r3, sel_registerName("_f9h2:r:m:g:"));
        if (m) { o_f9h2 = method_setImplementation(m, (IMP)f9h2_repl); tlog(@"[hook] f9h2"); }
    }
    if (!o_json) {
        Class jc = objc_getClass("NSJSONSerialization");
        Method m = class_getClassMethod(jc, sel_registerName("JSONObjectWithData:options:error:"));
        if (m) { o_json = method_setImplementation(m, (IMP)json_repl); tlog(@"[hook] json"); }
    }
    struct rebinding r[] = {
        { "CCHmac", (void *)repl_CCHmac, (void **)&orig_CCHmac },
    };
    rebind_symbols(r, 1);
    tlog(@"[hook] cchmac (fishhook)");
    apply_brk_patch();
}
static void wait_base(int tries) {
    g_base = meemo_base();
    if (!g_base && tries < 60) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{ wait_base(tries + 1); });
        return;
    }
    tlog([NSString stringWithFormat:@"base=%lx", (unsigned long)g_base]);
    install_hooks();
}
__attribute__((constructor)) static void init_dylib(void) {
    prepare_sig();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.8 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        tlog(@"ioszoonmenu native loaded");
        wait_base(0);
    });
}
