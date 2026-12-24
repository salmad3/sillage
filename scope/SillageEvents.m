// Report each closed TCP or connected UDP socket with its final byte counts.
//
// This reads the same per-socket counters as nettop, through a private macOS
// framework. It needs no entitlement or administrator access and never sees
// packet contents. Every symbol is resolved at run time. If one is missing the
// helper exits, and Sillage continues with polling.
//
// Output is one JSON object per line. {"ready":true} follows the sockets that
// were already open. The helper exits when standard input closes.
//
// With --tree PID it reports only the sockets of processes started under PID.
// Those include attempts that moved no data. On standard input, "?N" asks for the
// current counts of their open sockets and "=ID NAME" gives the unique ID of the
// command itself, which can exit before this helper sees it.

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
    void (*queryCounts)(Manager, void (^)(void));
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
    *(void **)&api.queryCounts = dlsym(lib, "NStatManagerQueryAllSources");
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

// macOS never reuses a unique ID, and a process keeps its original parent's ID
// after that parent exits. The layout follows proc_info.h in the XNU sources.
struct identity { uint64_t unique, parent; int pid; };
struct unique_info {
    uint8_t uuid[16];
    uint64_t unique, parent;
    int32_t version, parentVersion;
    uint64_t reserved[2];
};
enum { UNIQUE_INFO = 17, MAX_DEPTH = 64, MAX_FOLLOWED = 16384, MAX_EXITED = 32768, MAX_CHILDREN = 4096 };

@interface Program : NSObject
@property (copy) NSArray<NSString *> *parents;  // From the command down
@property (copy) NSString *name;
@end
@implementation Program
@end

static struct {
    int root;
    struct identity identity;
    dispatch_queue_t queue;
    unsigned long unknown, unaddressed;
    BOOL lost;
} tree;
// Every process in the tree by unique ID, including those that exited.
static NSMutableDictionary<NSNumber *, Program *> *known;
static NSMutableArray<NSNumber *> *exited;
static NSMutableDictionary<NSNumber *, dispatch_source_t> *followed;
// Reports the current counts of each open socket in the tree.
static NSMutableDictionary<NSValue *, void (^)(void)> *members;

static BOOL identify(int pid, struct identity *identity) {
    struct unique_info info = {0};
    if (pid < 1 || proc_pidinfo(pid, UNIQUE_INFO, 0, &info, sizeof info) != sizeof info) return NO;
    *identity = (struct identity){info.unique, info.parent, pid};
    return YES;
}

static NSString *program(int pid) {
    char path[PROC_PIDPATHINFO_MAXSIZE] = {0};
    NSString *executable = proc_pidpath(pid, path, sizeof path) > 0 ? [NSString stringWithUTF8String:path] : nil;
    if (executable) return executable.lastPathComponent;
    struct proc_bsdshortinfo info;
    if (proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, &info, sizeof info) != sizeof info) return @"";
    return [NSString stringWithUTF8String:info.pbsi_comm] ?: @"";
}

static NSArray *append(NSArray *parents, NSArray *names) {
    NSMutableArray *all = [parents mutableCopy];
    for (NSString *name in names) if (name.length) [all addObject:name];
    if (all.count > MAX_DEPTH) [all removeObjectsInRange:NSMakeRange(0, all.count - MAX_DEPTH)];
    return all;
}

static void remember(uint64_t unique, NSArray *parents, NSString *name) {
    Program *entry = [Program new];
    entry.parents = parents;
    entry.name = name;
    known[@(unique)] = entry;
}

static void follow(int pid, NSArray *parents);

static void followChildren(int pid, Program *entry) {
    int *children = calloc(MAX_CHILDREN, sizeof *children);
    int found = children ? proc_listchildpids(pid, children, MAX_CHILDREN * sizeof *children) : 0;
    if (found >= MAX_CHILDREN) tree.lost = YES;
    NSArray *parents = found > 0 ? append(entry.parents, @[entry.name]) : nil;
    for (int index = 0; index < MIN(found, MAX_CHILDREN); index++)
        if (children[index] != getpid()) follow(children[index], parents);
    free(children);
}

static void follow(int pid, NSArray *parents) {
    struct identity identity;
    if (!identify(pid, &identity)) return;
    NSNumber *key = @(identity.unique);
    if (followed[key]) return;
    if (followed.count >= MAX_FOLLOWED) {
        tree.lost = YES;
        return;
    }
    dispatch_source_t source = dispatch_source_create(
        DISPATCH_SOURCE_TYPE_PROC, (uintptr_t)pid,
        DISPATCH_PROC_FORK | DISPATCH_PROC_EXEC | DISPATCH_PROC_EXIT, tree.queue);
    if (!source) {
        tree.lost = YES;
        return;
    }
    followed[key] = source;
    if (!known[key]) remember(identity.unique, parents, pid == tree.root ? @"" : program(pid));
    Program *entry = known[key];
    dispatch_source_set_event_handler(source, ^{
        dispatch_source_t current = followed[key];
        if (!current) return;
        unsigned long events = dispatch_source_get_data(current);
        if (events & DISPATCH_PROC_EXEC) {
            NSString *name = program(pid);
            if (name.length) entry.name = name;
        }
        if (events & DISPATCH_PROC_FORK) followChildren(pid, entry);
        if (!(events & DISPATCH_PROC_EXIT)) return;
        [followed removeObjectForKey:key];
        dispatch_source_cancel(current);
        // Its children and last sockets still need its name for a while.
        [exited addObject:key];
        if (exited.count <= MAX_EXITED) return;
        [known removeObjectForKey:exited.firstObject];
        [exited removeObjectAtIndex:0];
    });
    dispatch_resume(source);
    // It may have forked before this source was ready.
    followChildren(pid, entry);
}

// Return the programs between the tree's root and this process, nil if it is
// outside the tree, or NSNull if an ancestor exited before it could be read.
static id lineage(struct identity process) {
    NSMutableArray *between = [NSMutableArray array];
    struct identity current = process;
    for (int depth = 0; depth < MAX_DEPTH; depth++) {
        Program *entry = known[@(current.unique)];
        if (entry) return append(depth ? append(entry.parents, @[entry.name]) : entry.parents, between);
        // Unique IDs only grow. A child of an older process is outside the tree,
        // such as the next command in a shell pipeline.
        if (current.unique <= tree.identity.unique) return nil;
        if (!current.parent) break;
        if (current.parent < tree.identity.unique) return nil;
        entry = known[@(current.parent)];
        if (entry) return append(append(entry.parents, @[entry.name]), between);
        struct proc_bsdshortinfo info;
        struct identity above;
        if (proc_pidinfo(current.pid, PROC_PIDT_SHORTBSDINFO, 0, &info, sizeof info) != sizeof info
            || !identify((int)info.pbsi_ppid, &above) || above.unique != current.parent) break;
        [between insertObject:program(above.pid) atIndex:0];
        current = above;
    }
    return NSNull.null;
}

static void watch(Source source, NSString *proto, double opened) {
    if (tree.root && !opened) return;
    __block NSDictionary *description = nil, *counts = nil, *process = nil;
    __block struct identity identity = {0};
    __block id parents = NSNull.null;
    __block BOOL counted = NO;
    NSValue *key = [NSValue valueWithPointer:source];
    void (^place)(void) = ^{
        if (!tree.root || parents != NSNull.null) return;
        // The socket keeps its owner's unique ID after that process exits.
        uint64_t unique = identity.unique ?: count(description, @"uniqueProcessID").unsignedLongLongValue;
        struct identity live;
        if (!identity.parent && identify([process[@"pid"] intValue], &live) && (!unique || live.unique == unique))
            identity = live;
        else identity.unique = unique;
        if (identity.unique) parents = lineage(identity);
    };
    api.onDescription(source, ^(CFDictionaryRef values) {
        description = [(__bridge NSDictionary *)values copy];
        if (!process || ![process[@"started"] intValue]) process = owner(description);
        place();
    });
    api.onCounts(source, ^(CFDictionaryRef values) {
        counts = [(__bridge NSDictionary *)values copy];
    });
    void (^report)(BOOL) = ^(BOOL open) {
        // The command's own ID can arrive after its child opened this socket.
        if (process) place();
        if (tree.root && !parents) return;
        NSArray *local = endpoint(description[@"localAddress"]), *remote = endpoint(description[@"remoteAddress"]);
        NSNumber *rx = count(counts, @"rxBytes"), *tx = count(counts, @"txBytes");
        BOOL placed = !tree.root || parents != NSNull.null;
        if (!process || !local || !remote || unspecified(remote)) {
            // An unconnected UDP socket names a destination only in each packet.
            if (tree.root && placed && !counted && [proto isEqual:@"UDP"] && tx.unsignedLongLongValue) {
                counted = YES;
                tree.unaddressed++;
            }
            return;
        }
        if (!placed) {
            if (!open) tree.unknown++;
            return;
        }
        if (!tree.root && !rx.unsignedLongLongValue && !tx.unsignedLongLongValue) return;
        char interface[IF_NAMESIZE] = "";
        if_indextoname([count(description, @"interface") unsignedIntValue], interface);
        NSMutableDictionary *event = [process mutableCopy];
        [event addEntriesFromDictionary:@{
            @"proto": proto, @"local": local, @"remote": remote, @"interface": @(interface),
            @"rx": rx, @"tx": tx, @"retrans": count(counts, @"txRetransmittedBytes"), @"opened": @(opened),
        }];
        if (tree.root) [event addEntriesFromDictionary:@{@"parents": parents, @"open": @(open)}];
        emit(event);
    };
    if (tree.root) members[key] = ^{ report(YES); };
    api.onRemoved(source, ^{
        [members removeObjectForKey:key];
        report(NO);
    });
    api.query(source);
}

static void snapshot(Manager tcp, Manager udp, long long number) {
    // A socket has no addresses when it is created. Read both again.
    void (^finish)(void) = ^{
        for (void (^report)(void) in members.allValues) report();
        emit(@{@"snapshot": @(number), @"unknown": @(tree.unknown), @"unaddressed": @(tree.unaddressed),
               @"surviving": @(followed.count > 1 ? followed.count - 1 : 0), @"lost": @(tree.lost)});
    };
    api.queryAll(tcp, ^{ api.queryAll(udp, ^{
        api.queryCounts(tcp, ^{ api.queryCounts(udp, finish); });
    }); });
}

// Sillage writes each short request at once, so a read holds whole lines.
static void answer(char *requests, Manager tcp, Manager udp) {
    for (char *line; (line = strsep(&requests, "\n"));) {
        char *rest = NULL;
        unsigned long long number = *line ? strtoull(line + 1, &rest, 10) : 0;
        if (*line == '?') snapshot(tcp, udp, (long long)number);
        else if (*line == '=' && number > tree.identity.unique && !known[@(number)])
            remember(number, @[], [NSString stringWithUTF8String:rest + (*rest == ' ')] ?: @"");
    }
}

int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc == 3 && !strcmp(argv[1], "--tree")) tree.root = atoi(argv[2]);
        if (argc != 1 && tree.root < 2) return 64;
        if (!loadAPI() || (tree.root && (!api.queryCounts || !identify(tree.root, &tree.identity)))) return 1;
        dispatch_queue_t queue = dispatch_queue_create("local.macscope.events", DISPATCH_QUEUE_SERIAL);
        if (tree.root) {
            members = [NSMutableDictionary dictionary];
            known = [NSMutableDictionary dictionary];
            exited = [NSMutableArray array];
            followed = [NSMutableDictionary dictionary];
            tree.queue = queue;
            dispatch_sync(queue, ^{ follow(tree.root, @[]); });
        }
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
            char buffer[4096];
            ssize_t length = read(STDIN_FILENO, buffer, sizeof buffer - 1);
            if (length <= 0) exit(0);
            buffer[length] = 0;
            if (tree.root) answer(buffer, tcp, udp);
        });
        dispatch_resume(input);
        dispatch_main();
    }
}
