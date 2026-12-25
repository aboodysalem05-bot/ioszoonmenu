#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <sys/mman.h>
#import <unistd.h>
#import <string.h>

static NSString *const kLogPath = @"/tmp/ioszoonmenu.log";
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

static uintptr_t g_base = 0;
static IMP o_json = NULL;
static NSDictionary *g_cached = nil;
static int g_patched = 0;

static uintptr_t meemo_base(void) {
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *n = _dyld_get_image_name(i);
        if (n && strstr(n, "MeemoApp.framework")) return (uintptr_t)_dyld_get_image_header(i);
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

static void apply_patches(void) {
    if (g_patched || !g_base) return;
    g_patched = 1;

    uintptr_t a1 = g_base + 0x525cc4;
    uint32_t cur1 = *(volatile uint32_t *)a1;
    if (cur1 == 0xd42aa000) {
        int r = patch32(a1, 0x14000054);
        tlog([NSString stringWithFormat:@"patch brk=%d", r]);
    } else {
        tlog([NSString stringWithFormat:@"brk mismatch %08x", cur1]);
    }

    int r2 = patch32(g_base + 0xf5410, 0xd2800000);
    tlog([NSString stringWithFormat:@"patch c6v1=%d", r2]);

    int r3 = patch32(g_base + 0xf5314, 0xd2800000);
    tlog([NSString stringWithFormat:@"patch f9h2=%d", r3]);
}

static id call_orig_json(NSData *data) {
    if (!o_json) return nil;
    NSError *err = nil;
    return ((id(*)(id, SEL, id, NSInteger, id *))o_json)(
        [NSJSONSerialization class],
        @selector(JSONObjectWithData:options:error:),
        data, 0, (id *)&err
    );
}

static NSDictionary *load_cached(void) {
    if (g_cached) return g_cached;
    NSData *data = [kCaptureJSON dataUsingEncoding:NSUTF8StringEncoding];
    id d = call_orig_json(data);
    if ([d isKindOfClass:[NSDictionary class]]) {
        g_cached = (NSDictionary *)d;
        return g_cached;
    }
    return nil;
}

static id json_repl(id self, SEL _cmd, NSData *data, NSJSONReadingOptions opt, NSError **err) {
    id res = ((id(*)(id, SEL, id, NSInteger, id *))o_json)(self, _cmd, data, (NSInteger)opt, (id *)err);
    @try {
        if ([res isKindOfClass:[NSDictionary class]]) {
            NSDictionary *d = (NSDictionary *)res;
            if (d[@"srv_sig"] || d[@"resources"] || d[@"messenger"]) {
                NSDictionary *cached = load_cached();
                if (cached) {
                    tlog(@"[JSON] substituted");
                    return cached;
                }
            }
        }
    } @catch(id e) {}
    return res;
}

static void install_hooks(void) {
    apply_patches();

    if (!o_json) {
        Class jc = objc_getClass("NSJSONSerialization");
        if (jc) {
            Method m = class_getClassMethod(jc, sel_registerName("JSONObjectWithData:options:error:"));
            if (m) {
                o_json = method_setImplementation(m, (IMP)json_repl);
                tlog(@"[hook] json");
            }
        }
    }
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
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.8 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        tlog(@"ioszoonmenu native loaded v2");
        wait_base(0);
    });
}
