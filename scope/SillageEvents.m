// Report each closed TCP or connected UDP socket with its final byte counts.
//
// This reads the same per-socket counters as nettop, through a private macOS
// framework. It needs no entitlement or administrator access and never sees
// packet contents. Every symbol is resolved at run time. If one is missing the
// helper exits, and Sillage continues with polling.
//
// Output is one JSON object per line. {"ready":true} follows the sockets that
// were already open. The helper exits when standard input closes.

#import <Foundation/Foundation.h>
#include <arpa/inet.h>
#include <dlfcn.h>
#include <libproc.h>
#include <net/if.h>
#include <netdb.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

typedef void *Manager;
typedef void *Source;

static struct {
    Manager (*create)(CFAllocatorRef, dispatch_queue_t, void (^)(Source, void *));
    int (*addTCP)(Manager, int, int);
    int (*addUDP)(Manager, int, int);
    void (*queryAll)(Manager, void (^)(void));
    void (*query)(Source);
    void (*onDescription)(Source, void (^)(CFDictionaryRef));
    void (*onCounts)(Source, void (^)(CFDictionaryRef));
    void (*onRemoved)(Source, void (^)(void));
} api;

static BOOL loadAPI(void) {
    void *lib = dlopen("/System/Library/PrivateFrameworks/NetworkStatistics.framework/NetworkStatistics", RTLD_NOW);
    if (!lib) return NO;
    *(void **)&api.create = dlsym(lib, "NStatManagerCreate");
    *(void **)&api.addTCP = dlsym(lib, "NStatManagerAddAllTCPWithFilter");
    *(void **)&api.addUDP = dlsym(lib, "NStatManagerAddAllUDPWithFilter");
    *(void **)&api.queryAll = dlsym(lib, "NStatManagerQueryAllSourcesDescriptions");
    *(void **)&api.query = dlsym(lib, "NStatSourceQueryDescription");
    *(void **)&api.onDescription = dlsym(lib, "NStatSourceSetDescriptionBlock");
    *(void **)&api.onCounts = dlsym(lib, "NStatSourceSetCountsBlock");
    *(void **)&api.onRemoved = dlsym(lib, "NStatSourceSetRemovedBlock");
    return api.create && api.addTCP && api.addUDP && api.queryAll && api.query
        && api.onDescription && api.onCounts && api.onRemoved;
}

static double uptime(void) {
    // The engine reads the same clock to place each socket in its interval.
    return (double)clock_gettime_nsec_np(CLOCK_UPTIME_RAW) / 1e9;
}

static void emit(NSDictionary *object) {
    NSData *json = [NSJSONSerialization dataWithJSONObject:object options:0 error:nil];
    if (!json) return;
    if (fwrite(json.bytes, 1, json.length, stdout) != json.length || fputc('\n', stdout) == EOF
        || fflush(stdout) == EOF) exit(0);
}

static NSArray *endpoint(id value) {
    if (![value isKindOfClass:NSData.class]) return nil;
    NSData *data = value;
    struct sockaddr_storage address = {0};
    if (data.length < sizeof(struct sockaddr_in) || data.length > sizeof address) return nil;
    memcpy(&address, data.bytes, data.length);
    socklen_t length = address.ss_family == AF_INET ? sizeof(struct sockaddr_in)
        : address.ss_family == AF_INET6 ? sizeof(struct sockaddr_in6) : 0;
    if (!length || data.length < length) return nil;
    char host[NI_MAXHOST], port[NI_MAXSERV];
    if (getnameinfo((struct sockaddr *)&address, length, host, sizeof host, port, sizeof port,
                    NI_NUMERICHOST | NI_NUMERICSERV)) return nil;
    int number = atoi(port);
    return number ? @[@(host), @(number)] : nil;
}

static BOOL unspecified(NSArray *endpoint) {
    return [@[@"0.0.0.0", @"::"] containsObject:endpoint[0]];
}

static NSNumber *count(NSDictionary *values, NSString *key) {
    id value = values[key];
    return [value isKindOfClass:NSNumber.class] ? @([value unsignedLongLongValue]) : @0;
}

// Read the owner as soon as the socket appears. A command line tool can exit
// before its socket closes.
static NSDictionary *owner(NSDictionary *description) {
    int pid = [count(description, @"processID") intValue];
    id reported = description[@"processName"];
    NSString *name = [reported isKindOfClass:NSString.class] ? reported : @"";
    struct proc_bsdinfo info;
    if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, sizeof info) != sizeof info)
        return @{@"pid": @(pid), @"name": name, @"path": @"", @"ppid": @0, @"started": @0};
    char path[PROC_PIDPATHINFO_MAXSIZE] = {0};
    NSString *executable = proc_pidpath(pid, path, sizeof path) > 0 ? [NSString stringWithUTF8String:path] : nil;
    return @{@"pid": @(pid), @"name": name, @"path": executable ?: @"",
             @"ppid": @(info.pbi_ppid), @"started": @(info.pbi_start_tvsec)};
}

static void watch(Source source, NSString *proto, double opened) {
    __block NSDictionary *description = nil, *counts = nil, *process = nil;
    api.onDescription(source, ^(CFDictionaryRef values) {
        description = [(__bridge NSDictionary *)values copy];
        if (!process || ![process[@"started"] intValue]) process = owner(description);
    });
    api.onCounts(source, ^(CFDictionaryRef values) {
        counts = [(__bridge NSDictionary *)values copy];
    });
    api.onRemoved(source, ^{
        NSArray *local = endpoint(description[@"localAddress"]), *remote = endpoint(description[@"remoteAddress"]);
        if (!process || !local || !remote || unspecified(remote)) return;
        NSNumber *rx = count(counts, @"rxBytes"), *tx = count(counts, @"txBytes");
        if (!rx.unsignedLongLongValue && !tx.unsignedLongLongValue) return;
        char interface[IF_NAMESIZE] = "";
        if_indextoname([count(description, @"interface") unsignedIntValue], interface);
        NSMutableDictionary *event = [process mutableCopy];
        [event addEntriesFromDictionary:@{
            @"proto": proto, @"local": local, @"remote": remote, @"interface": @(interface),
            @"rx": rx, @"tx": tx, @"retrans": count(counts, @"txRetransmittedBytes"), @"opened": @(opened),
        }];
        emit(event);
    });
    api.query(source);
}

int main(void) {
    @autoreleasepool {
        if (!loadAPI()) return 1;
        dispatch_queue_t queue = dispatch_queue_create("local.macscope.events", DISPATCH_QUEUE_SERIAL);
        __block BOOL ready = NO;
        Manager (^manager)(NSString *) = ^(NSString *proto) {
            return api.create(kCFAllocatorDefault, queue, ^(Source source, __unused void *context) {
                // A socket from before the session has no known opening time.
                // Only its bytes since a poll can be credited.
                watch(source, proto, ready ? uptime() : 0);
            });
        };
        Manager tcp = manager(@"TCP"), udp = manager(@"UDP");
        if (!tcp || !udp || api.addTCP(tcp, 0, 0) != 1 || api.addUDP(udp, 0, 0) != 1) return 1;
        api.queryAll(tcp, ^{
            api.queryAll(udp, ^{
                ready = YES;
                emit(@{@"ready": @YES});
            });
        });
        // Static storage keeps the source alive while dispatch_main runs.
        static dispatch_source_t input;
        input = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, STDIN_FILENO, 0, queue);
        dispatch_source_set_event_handler(input, ^{
            char buffer[64];
            if (read(STDIN_FILENO, buffer, sizeof buffer) <= 0) exit(0);
        });
        dispatch_resume(input);
        dispatch_main();
    }
}
