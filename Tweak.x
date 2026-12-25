#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <sys/mman.h>
#import <unistd.h>
#import <string.h>
#import <dlfcn.h>
#include <CommonCrypto/CommonHMAC.h>

static void tlog(NSString *s) {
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

static int patch32(uintptr_t addr, uint32_t new_insn) {
    if (!addr) return -1;
    uint32_t cur = *(volatile uint32_t *)addr;
    if (cur == new_insn) return 0;
    long ps = sysconf(_SC_PAGESIZE);
    uintptr_t page = addr & ~(uintptr_t)(ps - 1);
    if (mprotect((void *)page, ps, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) return -2;
    *(volatile uint32_t *)addr = new_insn;
    __builtin___clear_cache((char *)addr, (char *)addr + 4);
    mprotect((void *)page, ps, PROT_READ | PROT_EXEC);
    return 0;
}

static unsigned char g_realSig[32];
static int g_sigReady = 0;
static void prepare_sig(void) {
    if (g_sigReady) return;
    const char *hex = "825ebcdfc043920c73a9f87a42a755e002801ade6d0e740b479824e15a7e5dba";
    for (int i = 0; i < 32; i++) { unsigned int b; sscanf(hex + i*2, "%2x", &b); g_realSig[i] = (unsigned char)b; }
    g_sigReady = 1;
}

static void *g_tramp = NULL;
static void my_cchmac(CCHmacAlgorithm algo, const void *key, size_t keyLen, const void *data, size_t dataLen, void *macOut) {
    if (g_tramp) {
        ((void(*)(CCHmacAlgorithm,const void*,size_t,const void*,size_t,void*))g_tramp)(algo, key, keyLen, data, dataLen, macOut);
    }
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

static void hook_cchmac(void) {
    if (g_tramp) return;
    void *addr = dlsym(RTLD_DEFAULT, "CCHmac");
    if (!addr) { tlog(@"CCHmac not found"); return; }
    g_tramp = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_ANON | MAP_PRIVATE, -1, 0);
    if (g_tramp == MAP_FAILED) { g_tramp = NULL; return; }
    memcpy(g_tramp, addr, 16);
    uint32_t *t = (uint32_t *)((char *)g_tramp + 16);
    t[0] = 0x58000050;
    t[1] = 0xd61f0200;
    *(uint64_t *)((char *)g_tramp + 24) = (uint64_t)((uintptr_t)addr + 16);

    long ps = sysconf(_SC_PAGESIZE);
    uintptr_t page = (uintptr_t)addr & ~(uintptr_t)(ps - 1);
    mprotect((void *)page, ps, PROT_READ | PROT_WRITE | PROT_EXEC);
    uint32_t *a = (uint32_t *)addr;
    a[0] = 0x58000050;
    a[1] = 0xd61f0200;
    *(uint64_t *)((char *)addr + 8) = (uint64_t)(uintptr_t)my_cchmac;
    __builtin___clear_cache((char *)addr, (char *)addr + 16);
    mprotect((void *)page, ps, PROT_READ | PROT_EXEC);
    tlog(@"CCHmac hooked");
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

static NSDictionary *load_cached(void) {
    if (g_cached) return g_cached;
    if (!o_json) return nil;
    NSString *js = build_capture_json();
    if (!js) return nil;
    NSData *data = [js dataUsingEncoding:NSUTF8StringEncoding];
    NSError *err = nil;
    id d = ((id(*)(id, SEL, id, NSInteger, id *))o_json)(
        [NSJSONSerialization class],
        @selector(JSONObjectWithData:options:error:),
        data, 0, (id *)&err);
    if ([d isKindOfClass:[NSDictionary class]]) {
        g_cached = (NSDictionary *)d;
        return g_cached;
    }
    tlog([NSString stringWithFormat:@"cached parse failed: %@", err]);
    return nil;
}

static id json_repl(id self, SEL _cmd, NSData *data, NSJSONReadingOptions opt, NSError **err) {
    id res = ((id(*)(id, SEL, id, NSInteger, id *))o_json)(self, _cmd, data, (NSInteger)opt, (id *)err);
    @try {
        if ([res isKindOfClass:[NSDictionary class]]) {
            NSDictionary *d = (NSDictionary *)res;
            if (d[@"srv_sig"] || d[@"resources"] || d[@"messenger"]) {
                NSDictionary *cached = load_cached();
                if (cached) { tlog(@"[JSON] substituted"); return cached; }
            }
        }
    } @catch(id e) {}
    return res;
}

static uintptr_t g_meemo_base = 0;
static int g_meemo_patched = 0;

static void apply_meemo_patches(void) {
    if (g_meemo_patched || !g_meemo_base) return;
    g_meemo_patched = 1;
    int r1 = patch32(g_meemo_base + 0xf5410, 0xd2800000);
    int r2 = patch32(g_meemo_base + 0xf5314, 0xd2800000);
    int r3 = patch32(g_meemo_base + 0x525cc4, 0x14000054);
    tlog([NSString stringWithFormat:@"meemo patches: %d %d %d", r1, r2, r3]);
}

static void wait_meemo(int tries) {
    g_meemo_base = find_base("MeemoApp.framework");
    if (!g_meemo_base && tries < 60) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{ wait_meemo(tries + 1); });
        return;
    }
    tlog([NSString stringWithFormat:@"MeemoApp base=%lx", (unsigned long)g_meemo_base]);
    apply_meemo_patches();
    if (!o_json) {
        Class jc = objc_getClass("NSJSONSerialization");
        if (jc) {
            Method m = class_getClassMethod(jc, sel_registerName("JSONObjectWithData:options:error:"));
            if (m) { o_json = method_setImplementation(m, (IMP)json_repl); tlog(@"[hook] json"); }
        }
    }
    hook_cchmac();
}

__attribute__((constructor)) static void init_dylib(void) {
    prepare_sig();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        tlog(@"ioszoonmenu v5 loaded");
        wait_meemo(0);
    });
}
