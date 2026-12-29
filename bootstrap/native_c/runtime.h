/* rulang 可移植原生运行时。字符串以 UTF-8 字节保存，容器按引用共享。 */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef RULANG_NATIVE_RUNTIME_H
#define RULANG_NATIVE_RUNTIME_H
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <inttypes.h>
#include <errno.h>
#include <sys/stat.h>
#include <time.h>
#ifdef _WIN32
#include <direct.h>
#include <io.h>
#include <windows.h>
#else
#include <dirent.h>
#include <unistd.h>
#endif

typedef struct { int tag; int64_t i; void *p; } V;
typedef struct { size_t n, cap; unsigned char *p; } Buf;
typedef struct { size_t n, cap; V *p; } Vec;
typedef struct { V key, val; } Pair;
typedef struct { size_t n, cap; Pair *p; } Map;
enum { UNIT, INT, BOOL, STR, BYTES, LIST, MAP };
#define B(v) ((Buf *)(v).p)
#define L(v) ((Vec *)(v).p)
#define M(v) ((Map *)(v).p)

static void fail(const char *msg) { fprintf(stderr, "runtime error: %s\n", msg); exit(1); }
static void *allocn(size_t n) {
    void *p = calloc(n ? n : 1, 1);
    if (!p) fail("out of memory");
    return p;
}
static void *resize(void *p, size_t n) {
    void *q = realloc(p, n ? n : 1);
    if (!q) fail("out of memory");
    return q;
}
/* 托管对象只在指令边界回收，此时栈和局部槽均已登记。 */
typedef struct Obj { struct Obj *next; unsigned tag, marked; } Obj;
static Obj *objects;
static size_t object_count, gc_limit = 65536;
static void *managed(size_t n, unsigned tag) {
    Obj *o = allocn(sizeof(*o) + n);
    o->next = objects; o->tag = tag; objects = o; object_count++;
    return o + 1;
}
static V unit(void) { V v = {0, 0, NULL}; return v; }
static V vi(int64_t i) { V v = {INT, i, NULL}; return v; }
static V vb(int i) { V v = {BOOL, !!i, NULL}; return v; }
static V buffer(int tag, const unsigned char *p, size_t n) {
    Buf *b = managed(sizeof(*b), tag);
    b->n = n; b->cap = n + 1; b->p = allocn(b->cap);
    if (n) memcpy(b->p, p, n);
    V v = {tag, 0, b}; return v;
}
static V S(const unsigned char *p, size_t n) { return buffer(STR, p, n); }
static V cs(const char *s) { return S((const unsigned char *)s, strlen(s)); }
static V list(void) { V v = {LIST, 0, managed(sizeof(Vec), LIST)}; return v; }
static V map(void) { V v = {MAP, 0, managed(sizeof(Map), MAP)}; return v; }
static int64_t integer(V v) {
    if (v.tag != INT && v.tag != BOOL) fail("expected an integer");
    return v.i;
}
static void put(V v, V x) {
    if (v.tag == LIST) {
        Vec *a = L(v);
        if (a->n == a->cap) { a->cap = a->cap ? a->cap * 2 : 8; a->p = resize(a->p, a->cap * sizeof(V)); }
        a->p[a->n++] = x;
    } else if (v.tag == BYTES) {
        Buf *b = B(v); int64_t i = integer(x);
        if (i < 0 || i > 255) fail("byte value out of range");
        if (b->n + 1 >= b->cap) { b->cap = b->cap * 2 + 8; b->p = resize(b->p, b->cap); }
        b->p[b->n++] = (unsigned char)i; b->p[b->n] = 0;
    } else fail("append requires a list or bytes");
}
static int bytecmp(const unsigned char *a, size_t n, const unsigned char *b, size_t m) {
    int r = memcmp(a, b, n < m ? n : m);
    return r ? r : n < m ? -1 : n > m ? 1 : 0;
}
static int str_cmp(V a, V b) { return bytecmp(B(a)->p, B(a)->n, B(b)->p, B(b)->n); }
static int truth(V v) {
    switch (v.tag) {
    case UNIT: return 0;
    case INT: case BOOL: return v.i != 0;
    case STR: case BYTES: return B(v)->n != 0;
    case LIST: return L(v)->n != 0;
    case MAP: return M(v)->n != 0;
    default: fail("unknown value type"); return 0;
    }
}
static V display(V v);
static V keystr(V v) { return v.tag == STR ? v : display(v); }
static size_t map_pos(V m, V key, int *found) {
    key = keystr(key);
    size_t lo = 0, hi = M(m)->n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (str_cmp(M(m)->p[mid].key, key) < 0) lo = mid + 1; else hi = mid;
    }
    *found = lo < M(m)->n && str_cmp(M(m)->p[lo].key, key) == 0;
    return lo;
}
static void setv(V obj, V key, V val) {
    if (obj.tag == MAP) {
        int found; size_t i = map_pos(obj, key, &found); Map *m = M(obj);
        if (found) { m->p[i].val = val; return; }
        if (m->n == m->cap) { m->cap = m->cap ? m->cap * 2 : 8; m->p = resize(m->p, m->cap * sizeof(Pair)); }
        memmove(m->p + i + 1, m->p + i, (m->n - i) * sizeof(Pair));
        m->p[i].key = keystr(key); m->p[i].val = val; m->n++; return;
    }
    int64_t i = integer(key);
    if (i < 0) fail("index out of bounds");
    if (obj.tag == LIST && (uint64_t)i < L(obj)->n) { L(obj)->p[i] = val; return; }
    if (obj.tag == BYTES && (uint64_t)i < B(obj)->n) {
        int64_t n = integer(val); if (n < 0 || n > 255) fail("byte value out of range");
        B(obj)->p[i] = (unsigned char)n; return;
    }
    fail("indexed write out of bounds");
}
/* 返回一个 UTF-8 码点的字节数，非法输入返回零。 */
static size_t utf8n(const unsigned char *p, size_t n) {
    if (!n) return 0;
    unsigned c = p[0]; size_t k;
    if (c < 128) return 1;
    if (c >= 194 && c <= 223) k = 2;
    else if (c >= 224 && c <= 239) k = 3;
    else if (c >= 240 && c <= 244) k = 4;
    else return 0;
    if (n < k) return 0;
    for (size_t i = 1; i < k; i++) if ((p[i] & 192) != 128) return 0;
    if ((c == 224 && p[1] < 160) || (c == 237 && p[1] > 159)
        || (c == 240 && p[1] < 144) || (c == 244 && p[1] > 143)) return 0;
    return k;
}
static size_t strlen_chars(V v) {
    size_t i = 0, count = 0;
    while (i < B(v)->n) {
        size_t k = utf8n(B(v)->p + i, B(v)->n - i);
        if (!k) fail("invalid UTF-8");
        i += k; count++;
    }
    return count;
}
static size_t length(V v) {
    if (v.tag == STR) return strlen_chars(v);
    if (v.tag == BYTES) return B(v)->n;
    if (v.tag == LIST) return L(v)->n;
    if (v.tag == MAP) return M(v)->n;
    fail("length requires a container or string"); return 0;
}
static size_t char_offset(V v, size_t idx) {
    size_t i = 0;
    while (idx && i < B(v)->n) {
        size_t k = utf8n(B(v)->p + i, B(v)->n - i);
        if (!k) fail("invalid UTF-8");
        i += k; idx--;
    }
    return i;
}
static V getv(V obj, V key) {
    if (obj.tag == MAP) { int found; size_t i = map_pos(obj, key, &found); return found ? M(obj)->p[i].val : unit(); }
    int64_t i = integer(key); if (i < 0) fail("index out of bounds");
    if (obj.tag == LIST && (uint64_t)i < L(obj)->n) return L(obj)->p[i];
    if (obj.tag == BYTES && (uint64_t)i < B(obj)->n) return vi(B(obj)->p[i]);
    if (obj.tag == STR) {
        size_t p = char_offset(obj, (size_t)i);
        size_t k = utf8n(B(obj)->p + p, B(obj)->n - p);
        if (k) return S(B(obj)->p + p, k);
    }
    fail("index out of bounds"); return unit();
}
static int equal(V a, V b) {
    if ((a.tag == INT || a.tag == BOOL) && (b.tag == INT || b.tag == BOOL)) return a.i == b.i;
    if (a.tag != b.tag) return 0;
    if (a.tag == UNIT) return 1;
    if (a.tag == STR || a.tag == BYTES) return str_cmp(a, b) == 0;
    if (a.tag == LIST) {
        if (L(a)->n != L(b)->n) return 0;
        for (size_t i = 0; i < L(a)->n; i++) if (!equal(L(a)->p[i], L(b)->p[i])) return 0;
        return 1;
    }
    if (a.tag == MAP) {
        if (M(a)->n != M(b)->n) return 0;
        for (size_t i = 0; i < M(a)->n; i++)
            if (str_cmp(M(a)->p[i].key, M(b)->p[i].key) || !equal(M(a)->p[i].val, M(b)->p[i].val)) return 0;
        return 1;
    }
    return 0;
}
static V joinbuf(V a, V b, int tag) {
    size_t n = B(a)->n, m = B(b)->n;
    V r = buffer(tag, NULL, 0); Buf *x = B(r);
    x->cap = n + m + 1; x->p = resize(x->p, x->cap); x->n = n + m;
    memcpy(x->p, B(a)->p, n); memcpy(x->p + n, B(b)->p, m); x->p[n + m] = 0;
    return r;
}
static V display(V v) {
    char tmp[64];
    switch (v.tag) {
    case UNIT: return cs("unit");
    case INT: snprintf(tmp, sizeof(tmp), "%" PRId64, v.i); return cs(tmp);
    case BOOL: return cs(v.i ? "true" : "false");
    case STR: return v;
    case BYTES: snprintf(tmp, sizeof(tmp), "<bytes:%zu>", B(v)->n); return cs(tmp);
    case LIST: {
        V r = cs("[");
        for (size_t i = 0; i < L(v)->n; i++) {
            if (i) r = joinbuf(r, cs(", "), STR);
            r = joinbuf(r, display(L(v)->p[i]), STR);
        }
        return joinbuf(r, cs("]"), STR);
    }
    case MAP: {
        V r = cs("{");
        for (size_t i = 0; i < M(v)->n; i++) {
            if (i) r = joinbuf(r, cs(", "), STR);
            r = joinbuf(r, M(v)->p[i].key, STR);
            r = joinbuf(r, cs(": "), STR);
            r = joinbuf(r, display(M(v)->p[i].val), STR);
        }
        return joinbuf(r, cs("}"), STR);
    }
    }
    fail("unknown value type"); return unit();
}
static V add(V a, V b) {
    if (a.tag == STR || b.tag == STR) return joinbuf(display(a), display(b), STR);
    if (a.tag == BYTES && b.tag == BYTES) return joinbuf(a, b, BYTES);
    int64_t x = integer(a), y = integer(b);
    if ((y > 0 && x > INT64_MAX - y) || (y < 0 && x < INT64_MIN - y)) fail("integer addition overflow");
    return vi(x + y);
}
static V arithmetic(int op, V a, V b) {
    if (op == 8) return add(a, b);
    int64_t x = integer(a), y = integer(b);
    if (op == 9) {
        if ((y < 0 && x > INT64_MAX + y) || (y > 0 && x < INT64_MIN + y)) fail("integer subtraction overflow");
        return vi(x - y);
    }
    if (op == 10) {
        if (x && y && ((x > 0 && y > 0 && x > INT64_MAX / y)
            || (x > 0 && y < 0 && y < INT64_MIN / x)
            || (x < 0 && y > 0 && x < INT64_MIN / y)
            || (x < 0 && y < 0 && x < INT64_MAX / y))) fail("integer multiplication overflow");
        return vi(x * y);
    }
    if (!y) fail("division by zero");
    if (x == INT64_MIN && y == -1) fail("integer division overflow");
    return vi(op == 11 ? x / y : x % y);
}
static int order(V a, V b) {
    if (a.tag == STR && b.tag == STR) return str_cmp(a, b);
    int64_t x = integer(a), y = integer(b);
    return x < y ? -1 : x > y ? 1 : 0;
}
static V compare(int op, V a, V b) {
    if (op == 14) return vb(equal(a, b));
    if (op == 15) return vb(!equal(a, b));
    int c = order(a, b);
    return vb(op == 16 ? c < 0 : op == 17 ? c <= 0 : op == 18 ? c > 0 : c >= 0);
}
static V rangev(V a, V b) {
    int64_t x = integer(a), y = integer(b);
    if (y < x || (uint64_t)y - (uint64_t)x > 1000000) fail("invalid range length");
    V r = list();
    while (x < y) { put(r, vi(x)); x++; }
    return r;
}

static V *K, *G, *stackv;
static size_t sp, stackcap, kcount;
static int argc_v;
static char **argv_v;
typedef struct Frame { V *locals; size_t n; struct Frame *prev; } Frame;
static Frame *frames;
static void enter_frame(Frame *f, V *locals, size_t n) {
    f->locals = locals; f->n = n; f->prev = frames; frames = f;
}
static void leave_frame(Frame *f) { frames = f->prev; }
static void mark(V v) {
    if (v.tag < STR || v.tag > MAP || !v.p) return;
    Obj *o = ((Obj *)v.p) - 1;
    if (o->marked) return;
    o->marked = 1;
    if (v.tag == LIST) {
        for (size_t i = 0; i < L(v)->n; i++) mark(L(v)->p[i]);
    } else if (v.tag == MAP) {
        for (size_t i = 0; i < M(v)->n; i++) { mark(M(v)->p[i].key); mark(M(v)->p[i].val); }
    }
}
static void tick(void) {
    if (object_count < gc_limit) return;
    for (size_t i = 0; i < kcount; i++) { mark(K[i]); mark(G[i]); }
    for (size_t i = 0; i < sp; i++) mark(stackv[i]);
    for (Frame *f = frames; f; f = f->prev)
        for (size_t i = 0; i < f->n; i++) mark(f->locals[i]);
    Obj **p = &objects;
    while (*p) {
        Obj *o = *p;
        if (o->marked) { o->marked = 0; p = &o->next; continue; }
        void *data = o + 1;
        if (o->tag == STR || o->tag == BYTES) free(((Buf *)data)->p);
        else if (o->tag == LIST) free(((Vec *)data)->p);
        else if (o->tag == MAP) free(((Map *)data)->p);
        *p = o->next; free(o); object_count--;
    }
    gc_limit = object_count * 2 + 65536;
}
static void shutdown_runtime(void) {
    Obj *o = objects;
    while (o) {
        Obj *next = o->next; void *data = o + 1;
        if (o->tag == STR || o->tag == BYTES) free(((Buf *)data)->p);
        else if (o->tag == LIST) free(((Vec *)data)->p);
        else if (o->tag == MAP) free(((Map *)data)->p);
        free(o); o = next;
    }
    objects = NULL; object_count = 0;
    free(K); free(G); free(stackv); K = NULL; G = NULL; stackv = NULL;
}
static void P(V v) {
    if (sp == stackcap) {
        stackcap = stackcap ? stackcap * 2 : 1024;
        stackv = resize(stackv, stackcap * sizeof(V));
    }
    stackv[sp++] = v;
}
static V Q(void) {
    if (!sp) fail("operand stack underflow");
    return stackv[--sp];
}
/* 不含跳转、函数调用与返回的指令。 */
static void I(int op, unsigned a, unsigned b, unsigned c, V *locals) {
    tick();
    V x, y, z, r;
    switch (op) {
    case 0: return;
    case 1:
        x = K[b]; if (x.tag == BYTES) x = buffer(BYTES, B(x)->p, B(x)->n);
        P(x); return;
    case 2: P(locals[a]); return;
    case 3: locals[a] = Q(); return;
    case 4: P(G[b]); return;
    case 5: G[b] = Q(); return;
    case 6: (void)Q(); return;
    case 7: x = Q(); P(x); P(x); return;
    case 8: case 9: case 10: case 11: case 12:
        y = Q(); x = Q(); P(arithmetic(op, x, y)); return;
    case 13: x = Q(); P(arithmetic(9, vi(0), x)); return;
    case 14: case 15: case 16: case 17: case 18: case 19:
        y = Q(); x = Q(); P(compare(op, x, y)); return;
    case 20: P(vb(!truth(Q()))); return;
    case 21: y = Q(); x = Q(); P(getv(x, y)); return;
    case 22: z = Q(); y = Q(); x = Q(); setv(x, y, z); P(z); return;
    case 23: P(vi((int64_t)length(Q()))); return;
    case 29:
        r = list();
        for (unsigned i = 0; i < c; i++) put(r, unit());
        while (c) L(r)->p[--c] = Q();
        P(r); return;
    case 30:
        r = map();
        /* 按源码顺序写入，重复键由后一个值覆盖。 */
        if (sp < (size_t)c * 2) fail("operand stack underflow");
        for (unsigned i = 0; i < c; i++) {
            size_t j = sp - (size_t)c * 2 + (size_t)i * 2;
            setv(r, stackv[j], stackv[j + 1]);
        }
        sp -= (size_t)c * 2; P(r); return;
    case 31: P(vb(1)); return;
    case 32: P(vb(0)); return;
    case 33: P(unit()); return;
    case 34: y = Q(); x = Q(); P(rangev(x, y)); return;
    default: fail("unknown opcode");
    }
}
static int same(const char *a, const char *b) { return strcmp(a, b) == 0; }
static const char *canonical(const char *s) {
    if (same(s, "std::core::to_str")) return "str";
    if (same(s, "std::core::to_int")) return "int";
    if (same(s, "std::core::to_bool")) return "bool";
    if (same(s, "std::core::type_of")) return "type_of";
    if (same(s, "std::bytes::from_str")) return "bytes_of";
    if (same(s, "std::bytes::to_str")) return "text_of";
    if (same(s, "std::fs::read_bytes")) return "read_bytes";
    if (same(s, "remove_file")) return "remove";
    if (same(s, "std::env::get") || same(s, "env_get")) return "env_get";
    if (same(s, "std::env::set") || same(s, "env_set")) return "env_set";
    if (same(s, "std::env::cwd") || same(s, "cwd")) return "env_cwd";
    if (same(s, "std::env::all")) return "env_all";
    if (same(s, "std::time::now_ms") || same(s, "now_ms")) return "now_ms";
    if (same(s, "std::time::now_sec") || same(s, "now_sec")) return "now_sec";
    if (same(s, "std::time::sleep_ms") || same(s, "sleep_ms")) return "sleep_ms";
    if (same(s, "std::time::format_utc") || same(s, "format_utc")) return "format_utc";
    const char *last = strrchr(s, ':');
    if (last && last > s && last[-1] == ':') return last + 1;
    return s;
}
static const char *typename_v(V v) {
    static const char *names[] = {"unit", "int", "bool", "str", "bytes", "list", "map"};
    if (v.tag < UNIT || v.tag > MAP) fail("unknown value type");
    return names[v.tag];
}
static const char *pathstr(V v) {
    if (v.tag != STR || memchr(B(v)->p, 0, B(v)->n)) fail("invalid file path");
    return (const char *)B(v)->p;
}
static V readfile(V path, int tag) {
    FILE *f = fopen(pathstr(path), "rb"); if (!f) fail("failed to read file");
    V r = buffer(BYTES, NULL, 0);
    unsigned char chunk[8192]; size_t n;
    while ((n = fread(chunk, 1, sizeof(chunk), f)) != 0) {
        Buf *b = B(r);
        if (b->n + n + 1 > b->cap) {
            b->cap = (b->n + n + 1) * 2; b->p = resize(b->p, b->cap);
        }
        memcpy(b->p + b->n, chunk, n); b->n += n; b->p[b->n] = 0;
    }
    if (ferror(f) || fclose(f)) fail("failed to read file");
    if (tag == STR) { r.tag = STR; (void)strlen_chars(r); }
    return r;
}
static V writefile(V path, V data) {
    if (data.tag != STR && data.tag != BYTES) fail("write requires a string or bytes");
    FILE *f = fopen(pathstr(path), "wb"); if (!f) fail("failed to write file");
    size_t n = fwrite(B(data)->p, 1, B(data)->n, f);
    int e = fclose(f); if (n != B(data)->n || e) fail("failed to write file");
    return vi((int64_t)B(data)->n);
}
static V appendfile(V path, V data) {
    if (data.tag != STR && data.tag != BYTES) data = display(data);
    FILE *f = fopen(pathstr(path), "ab"); if (!f) fail("failed to append to file");
    size_t n = fwrite(B(data)->p, 1, B(data)->n, f);
    int e = fclose(f); if (n != B(data)->n || e) fail("failed to append to file");
    return vi((int64_t)n);
}
static int cmp_string_values(const void *x, const void *y) {
    return str_cmp(*(const V *)x, *(const V *)y);
}
static V list_directory(V path) {
    V out = list();
#ifdef _WIN32
    size_t n = B(path)->n;
    char *pattern = allocn(n + 3);
    memcpy(pattern, B(path)->p, n);
    if (n && pattern[n - 1] != '/' && pattern[n - 1] != '\\') pattern[n++] = '\\';
    pattern[n++] = '*'; pattern[n] = 0;
    struct _finddata_t entry;
    intptr_t h = _findfirst(pattern, &entry); free(pattern);
    if (h == -1) fail("failed to list directory");
    do {
        if (strcmp(entry.name, ".") && strcmp(entry.name, "..")) put(out, cs(entry.name));
    } while (_findnext(h, &entry) == 0);
    _findclose(h);
#else
    DIR *d = opendir(pathstr(path)); if (!d) fail("failed to list directory");
    struct dirent *entry;
    while ((entry = readdir(d)) != NULL)
        if (strcmp(entry->d_name, ".") && strcmp(entry->d_name, "..")) put(out, cs(entry->d_name));
    if (closedir(d)) fail("failed to list directory");
#endif
    qsort(L(out)->p, L(out)->n, sizeof(V), cmp_string_values);
    return out;
}
static int mkdir_component(const char *path) {
#ifdef _WIN32
    int rc = _mkdir(path);
#else
    int rc = mkdir(path, 0777);
#endif
    return rc == 0 || errno == EEXIST;
}
static V mkdir_tree(V path) {
    const char *src = pathstr(path); size_t n = B(path)->n;
    char *tmp = allocn(n + 1); memcpy(tmp, src, n + 1);
    for (size_t i = 1; i < n; i++) {
        if (tmp[i] != '/' && tmp[i] != '\\') continue;
#ifdef _WIN32
        if (i == 2 && tmp[1] == ':') continue;
#endif
        char save = tmp[i]; tmp[i] = 0;
        if (!mkdir_component(tmp)) { free(tmp); fail("failed to create directory"); }
        tmp[i] = save;
    }
    if (!mkdir_component(tmp)) { free(tmp); fail("failed to create directory"); }
    free(tmp);
    return unit();
}
static char *child_path(const char *parent, const char *name) {
    size_t a = strlen(parent), b = strlen(name);
    char *out = allocn(a + b + 2);
    memcpy(out, parent, a); size_t i = a;
    if (i && parent[i - 1] != '/' && parent[i - 1] != '\\') out[i++] = '/';
    memcpy(out + i, name, b + 1); return out;
}
static void remove_tree(const char *path) {
#ifdef _WIN32
    struct _stat st;
    if (_stat(path, &st) || !(st.st_mode & _S_IFDIR)) {
        if (remove(path)) fail("failed to remove path");
        return;
    }
    size_t n = strlen(path); char *pattern = allocn(n + 3);
    memcpy(pattern, path, n); if (n && path[n - 1] != '/' && path[n - 1] != '\\') pattern[n++] = '\\';
    pattern[n++] = '*'; pattern[n] = 0;
    struct _finddata_t entry; intptr_t h = _findfirst(pattern, &entry); free(pattern);
    if (h == -1) fail("failed to list directory for removal");
    do {
        if (!strcmp(entry.name, ".") || !strcmp(entry.name, "..")) continue;
        char *child = child_path(path, entry.name); remove_tree(child); free(child);
    } while (_findnext(h, &entry) == 0);
    _findclose(h);
    if (_rmdir(path)) fail("failed to remove directory");
#else
    struct stat st;
    if (lstat(path, &st) || !S_ISDIR(st.st_mode) || S_ISLNK(st.st_mode)) {
        if (remove(path)) fail("failed to remove path");
        return;
    }
    DIR *d = opendir(path); if (!d) fail("failed to list directory for removal");
    struct dirent *entry;
    while ((entry = readdir(d)) != NULL) {
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
        char *child = child_path(path, entry->d_name); remove_tree(child); free(child);
    }
    if (closedir(d) || rmdir(path)) fail("failed to remove directory");
#endif
}
static int64_t unix_ms(void) {
    struct timespec ts;
    if (timespec_get(&ts, TIME_UTC) != TIME_UTC) fail("failed to read system time");
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
static V utc_time(V ms) {
    int64_t t = integer(ms), sec = t / 1000;
    if (t < 0 && t % 1000) sec--;
    time_t stamp = (time_t)sec; struct tm tmv;
#ifdef _WIN32
    if (gmtime_s(&tmv, &stamp)) fail("failed to format UTC time");
#else
    if (!gmtime_r(&stamp, &tmv)) fail("failed to format UTC time");
#endif
    char text[64];
    if (strftime(text, sizeof(text), "%Y-%m-%dT%H:%M:%SZ", &tmv) == 0) fail("failed to format UTC time");
    return cs(text);
}
static V env_all(void) {
    V out = map();
#ifdef _WIN32
    char **envp = _environ;
#else
    extern char **environ; char **envp = environ;
#endif
    for (char **p = envp; p && *p; p++) {
        const char *eq = strchr(*p, '='); if (!eq || eq == *p) continue;
        V key = S((const unsigned char *)*p, (size_t)(eq - *p));
        setv(out, key, cs(eq + 1));
    }
    return out;
}
static V textof(V v) {
    if (v.tag != BYTES) fail("text_of expects bytes");
    V r = buffer(STR, NULL, 0);
    Buf *out = B(r);
    out->cap = B(v)->n * 3 + 1; out->p = resize(out->p, out->cap);
    for (size_t i = 0; i < B(v)->n;) {
        const unsigned char *p = B(v)->p + i; size_t n = B(v)->n - i;
        size_t k = utf8n(p, n);
        if (k) { memcpy(out->p + out->n, p, k); out->n += k; i += k; }
        else {
            size_t used = 1;
            if (p[0] >= 194 && p[0] <= 244) {
                size_t want = p[0] <= 223 ? 2 : p[0] <= 239 ? 3 : 4;
                while (used < n && used < want && (p[used] & 192) == 128) {
                    if (used == 1 && ((p[0] == 224 && p[1] < 160) || (p[0] == 237 && p[1] > 159)
                        || (p[0] == 240 && p[1] < 144) || (p[0] == 244 && p[1] > 143))) break;
                    used++;
                }
            }
            out->p[out->n++] = 239; out->p[out->n++] = 191; out->p[out->n++] = 189; i += used;
        }
    }
    out->p[out->n] = 0; return r;
}
static V slicev(V v, int64_t start, int64_t end) {
    size_t n = length(v);
    size_t e = end < 0 ? 0 : (uint64_t)end > n ? n : (size_t)end;
    size_t s = start < 0 ? 0 : (uint64_t)start > e ? e : (size_t)start;
    if (v.tag == STR) {
        size_t a = char_offset(v, s), b = char_offset(v, e);
        return S(B(v)->p + a, b - a);
    }
    if (v.tag == BYTES) return buffer(BYTES, B(v)->p + s, e - s);
    if (v.tag == LIST) {
        V r = list(); for (size_t i = s; i < e; i++) put(r, L(v)->p[i]); return r;
    }
    fail("slice requires a container"); return unit();
}
static uint32_t codepoint(V v) {
    if (v.tag != STR || !B(v)->n) fail("ord requires a non-empty string");
    unsigned char *p = B(v)->p; size_t n = utf8n(p, B(v)->n);
    if (!n) fail("invalid UTF-8");
    uint32_t x = p[0] & (n == 1 ? 127 : n == 2 ? 31 : n == 3 ? 15 : 7);
    for (size_t i = 1; i < n; i++) x = (x << 6) | (p[i] & 63);
    return x;
}
static V chr_v(int64_t x) {
    if (x < 0 || x > 0x10ffff || (x >= 0xd800 && x <= 0xdfff)) fail("invalid Unicode code point");
    unsigned char p[4]; size_t n;
    if (x < 128) { p[0] = (unsigned char)x; n = 1; }
    else if (x < 2048) { p[0] = 192 | (x >> 6); p[1] = 128 | (x & 63); n = 2; }
    else if (x < 65536) {
        p[0] = 224 | (x >> 12); p[1] = 128 | ((x >> 6) & 63); p[2] = 128 | (x & 63); n = 3;
    } else {
        p[0] = 240 | (x >> 18); p[1] = 128 | ((x >> 12) & 63);
        p[2] = 128 | ((x >> 6) & 63); p[3] = 128 | (x & 63); n = 4;
    }
    return S(p, n);
}

static int whitespace(uint32_t c) {
    return (c >= 9 && c <= 13) || c == 32 || c == 133 || c == 160 || c == 5760
        || (c >= 8192 && c <= 8202) || c == 8232 || c == 8233 || c == 8239 || c == 8287 || c == 12288;
}
static size_t str_find(V a, V b, size_t start) {
    Buf *x = B(a), *y = B(b);
    if (start > x->n || y->n > x->n - start) return SIZE_MAX;
    for (size_t i = start; i <= x->n - y->n; i++)
        if (!memcmp(x->p + i, y->p, y->n)) return i;
    return SIZE_MAX;
}
static V trim_v(V v) {
    if (v.tag != STR) fail("trim expects str");
    Buf *b = B(v); size_t start = b->n, end = b->n;
    for (size_t i = 0; i < b->n;) {
        size_t k = utf8n(b->p + i, b->n - i); if (!k) fail("invalid UTF-8");
        V ch = S(b->p + i, k);
        if (!whitespace(codepoint(ch))) { if (start == b->n) start = i; end = i + k; }
        i += k;
    }
    return S(b->p + start, end - start);
}
static void appendbuf(V v, const unsigned char *p, size_t n) {
    Buf *b = B(v);
    if (b->n + n + 1 > b->cap) { b->cap = (b->n + n + 1) * 2; b->p = resize(b->p, b->cap); }
    memcpy(b->p + b->n, p, n); b->n += n; b->p[b->n] = 0;
}
static V split_v(V v, V sep) {
    if (v.tag != STR || sep.tag != STR) fail("split expects strings");
    V r = list(); Buf *b = B(v);
    if (!B(sep)->n) {
        for (size_t i = 0; i < b->n;) {
            size_t k = utf8n(b->p + i, b->n - i); if (!k) fail("invalid UTF-8");
            put(r, S(b->p + i, k)); i += k;
        }
        return r;
    }
    size_t pos = 0, at;
    while ((at = str_find(v, sep, pos)) != SIZE_MAX) {
        put(r, S(b->p + pos, at - pos)); pos = at + B(sep)->n;
    }
    put(r, S(b->p + pos, b->n - pos)); return r;
}
static int string_test(V a, V b, int suffix) {
    Buf *x = B(a), *y = B(b);
    return x->n >= y->n && !memcmp(x->p + (suffix ? x->n - y->n : 0), y->p, y->n);
}
static V to_int(V v) {
    if (v.tag == INT || v.tag == BOOL) return vi(v.i);
    if (v.tag != STR) fail("int expects an integer or string");
    V s = trim_v(v); const char *p = (const char *)B(s)->p; char *end;
    errno = 0; intmax_t n = strtoimax(p, &end, 10);
    if (errno || end == p || (size_t)(end - p) != B(s)->n) fail("invalid integer format");
    return vi((int64_t)n);
}
static const char hex_digits[] = "0123456789abcdef";
static V hex_raw(const unsigned char *data, size_t n) {
    V out = buffer(STR, NULL, 0); Buf *b = B(out); b->cap = n * 2 + 1; b->p = resize(b->p, b->cap);
    for (size_t i = 0; i < n; i++) {
        unsigned c = data[i]; b->p[b->n++] = hex_digits[c >> 4]; b->p[b->n++] = hex_digits[c & 15];
    }
    b->p[b->n] = 0; return out;
}
static V hex_encode(V v) { V in = display(v); return hex_raw(B(in)->p, B(in)->n); }
static int hex_value(unsigned char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static V hex_decode(V v) {
    if (v.tag != STR || B(v)->n % 2) fail("invalid hex string length");
    V out = {BYTES, 0, managed(sizeof(Buf), BYTES)}; Buf *b = B(out);
    b->n = B(v)->n / 2; b->cap = b->n + 1; b->p = allocn(b->cap);
    for (size_t i = 0; i < b->n; i++) {
        int hi = hex_value(B(v)->p[i * 2]), lo = hex_value(B(v)->p[i * 2 + 1]);
        if (hi < 0 || lo < 0) fail("invalid hex character");
        b->p[i] = (unsigned char)((hi << 4) | lo);
    }
    return out;
}
static V base64_encode(V v) {
    static const char tab[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    V in = display(v), out = buffer(STR, NULL, 0); Buf *b = B(out);
    size_t n = B(in)->n, cap = ((n + 2) / 3) * 4 + 1; b->cap = cap; b->p = resize(b->p, cap);
    for (size_t i = 0; i < n; i += 3) {
        unsigned x = (unsigned)B(in)->p[i] << 16;
        if (i + 1 < n) x |= (unsigned)B(in)->p[i + 1] << 8;
        if (i + 2 < n) x |= B(in)->p[i + 2];
        b->p[b->n++] = tab[(x >> 18) & 63]; b->p[b->n++] = tab[(x >> 12) & 63];
        b->p[b->n++] = i + 1 < n ? tab[(x >> 6) & 63] : '=';
        b->p[b->n++] = i + 2 < n ? tab[x & 63] : '=';
    }
    b->p[b->n] = 0; return out;
}
static int base64_value(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62; if (c == '/') return 63; return -1;
}
static V base64_decode(V v) {
    if (v.tag != STR || B(v)->n % 4) fail("invalid Base64 string length");
    size_t n = B(v)->n, pad = n && B(v)->p[n - 1] == '=' ? 1 : 0;
    if (n > 1 && B(v)->p[n - 2] == '=') pad++;
    if (pad > 2) fail("invalid Base64 padding");
    V out = {BYTES, 0, managed(sizeof(Buf), BYTES)}; Buf *b = B(out);
    b->n = (n / 4) * 3 - pad; b->cap = b->n + 1; b->p = allocn(b->cap); size_t at = 0;
    for (size_t i = 0; i < n; i += 4) {
        int a = base64_value(B(v)->p[i]), c = base64_value(B(v)->p[i + 1]);
        int d = B(v)->p[i + 2] == '=' ? 0 : base64_value(B(v)->p[i + 2]);
        int e = B(v)->p[i + 3] == '=' ? 0 : base64_value(B(v)->p[i + 3]);
        int last = i + 4 == n;
        if (a < 0 || c < 0 || d < 0 || e < 0 || (!last && (B(v)->p[i + 2] == '=' || B(v)->p[i + 3] == '='))
            || (B(v)->p[i + 2] == '=' && B(v)->p[i + 3] != '=')) fail("invalid Base64 character");
        unsigned x = ((unsigned)a << 18) | ((unsigned)c << 12) | ((unsigned)d << 6) | (unsigned)e;
        if (at < b->n) b->p[at++] = (unsigned char)(x >> 16);
        if (at < b->n) b->p[at++] = (unsigned char)(x >> 8);
        if (at < b->n) b->p[at++] = (unsigned char)x;
    }
    return out;
}
static uint32_t rotr32(uint32_t x, unsigned n) { return (x >> n) | (x << (32 - n)); }
static V sha256_v(V value) {
    static const uint32_t k[64] = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
    };
    V data = display(value); size_t n = B(data)->n;
    if (n > SIZE_MAX - 72) fail("SHA-256 input is too long");
    size_t total = ((n + 9 + 63) / 64) * 64; unsigned char *msg = allocn(total);
    memcpy(msg, B(data)->p, n); msg[n] = 0x80; uint64_t bits = (uint64_t)n * 8;
    for (int i = 0; i < 8; i++) msg[total - 1 - i] = (unsigned char)(bits >> (i * 8));
    uint32_t h[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    for (size_t off = 0; off < total; off += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; i++) { size_t j = off + (size_t)i * 4; w[i] = ((uint32_t)msg[j] << 24) | ((uint32_t)msg[j+1] << 16) | ((uint32_t)msg[j+2] << 8) | msg[j+3]; }
        for (int i = 16; i < 64; i++) {
            uint32_t s0 = rotr32(w[i-15],7) ^ rotr32(w[i-15],18) ^ (w[i-15] >> 3);
            uint32_t s1 = rotr32(w[i-2],17) ^ rotr32(w[i-2],19) ^ (w[i-2] >> 10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],z=h[7];
        for (int i = 0; i < 64; i++) {
            uint32_t s1=rotr32(e,6)^rotr32(e,11)^rotr32(e,25), ch=(e&f)^(~e&g);
            uint32_t t1=z+s1+ch+k[i]+w[i], s0=rotr32(a,2)^rotr32(a,13)^rotr32(a,22), maj=(a&b)^(a&c)^(b&c), t2=s0+maj;
            z=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=z;
    }
    free(msg); unsigned char digest[32];
    for (int i = 0; i < 8; i++) for (int j = 0; j < 4; j++) digest[i*4+j] = (unsigned char)(h[i] >> (24-j*8));
    return hex_raw(digest, sizeof(digest));
}
static V builtin(const char *raw, size_t n, V *a) {
    tick();
    const char *s = canonical(raw);
#define IS(x) same(s, x)
#define N(x) do { if (n != (x)) fail("wrong number of builtin arguments"); } while (0)
    if (IS("args")) {
        N(0); V r = list(); for (int i = 1; i < argc_v; i++) put(r, cs(argv_v[i])); return r;
    }
    if (IS("env_get")) {
        N(1); const char *value = getenv(pathstr(a[0])); return cs(value ? value : "");
    }
    if (IS("env_set")) {
        N(2); V value = display(a[1]);
#ifdef _WIN32
        if (_putenv_s(pathstr(a[0]), (const char *)B(value)->p)) fail("failed to set environment variable");
#else
        if (setenv(pathstr(a[0]), (const char *)B(value)->p, 1)) fail("failed to set environment variable");
#endif
        return unit();
    }
    if (IS("env_cwd")) {
        N(0); char path[PATH_MAX > 0 ? PATH_MAX : 4096];
#ifdef _WIN32
        if (!_getcwd(path, sizeof(path))) fail("failed to get current directory");
#else
        if (!getcwd(path, sizeof(path))) fail("failed to get current directory");
#endif
        return cs(path);
    }
    if (IS("env_all")) { N(0); return env_all(); }
    if (IS("now_ms")) { N(0); return vi(unix_ms()); }
    if (IS("now_sec")) { N(0); return vi(unix_ms() / 1000); }
    if (IS("sleep_ms")) {
        N(1); int64_t ms = integer(a[0]); if (ms <= 0) return unit();
#ifdef _WIN32
        Sleep((DWORD)ms);
#else
        struct timespec req = {ms / 1000, (ms % 1000) * 1000000};
        while (nanosleep(&req, &req) && errno == EINTR) { }
#endif
        return unit();
    }
    if (IS("format_utc")) { N(1); return utc_time(a[0]); }
    if (IS("fnv1a")) {
        N(1); V data = display(a[0]); uint64_t h = UINT64_C(0xcbf29ce484222325);
        for (size_t i = 0; i < B(data)->n; i++) { h ^= B(data)->p[i]; h *= UINT64_C(0x100000001b3); }
        char text[17]; snprintf(text, sizeof(text), "%016" PRIx64, h); return cs(text);
    }
    if (IS("sha256")) { N(1); return sha256_v(a[0]); }
    if (IS("hex_encode")) { N(1); return hex_encode(a[0]); }
    if (IS("hex_decode")) { N(1); return hex_decode(a[0]); }
    if (IS("base64_encode")) { N(1); return base64_encode(a[0]); }
    if (IS("base64_decode")) { N(1); return base64_decode(a[0]); }
    if (IS("print") || IS("println")) {
        for (size_t i = 0; i < n; i++) {
            if (i) fputc(' ', stdout);
            V v = display(a[i]); fwrite(B(v)->p, 1, B(v)->n, stdout);
        }
        if (IS("println")) fputc('\n', stdout);
        return unit();
    }
    if (IS("input")) {
        if (n > 1) fail("wrong number of builtin arguments");
        if (n) { V prompt = display(a[0]); fwrite(B(prompt)->p, 1, B(prompt)->n, stdout); fflush(stdout); }
        V result = buffer(STR, NULL, 0); int c;
        while ((c = fgetc(stdin)) != EOF && c != '\n') {
            unsigned char ch = (unsigned char)c; appendbuf(result, &ch, 1);
        }
        if (B(result)->n && B(result)->p[B(result)->n - 1] == '\r') B(result)->p[--B(result)->n] = 0;
        return result;
    }
    if (IS("exit")) { N(1); int code = (int)integer(a[0]); shutdown_runtime(); exit(code); }
    if (IS("panic") || IS("fail")) { N(1); V v = display(a[0]); fail((const char *)B(v)->p); }
    if (IS("type_of")) { N(1); return cs(typename_v(a[0])); }
    if (IS("str")) { N(1); return display(a[0]); }
    if (IS("int")) { N(1); return to_int(a[0]); }
    if (IS("bool")) { N(1); return vb(truth(a[0])); }
    if (IS("len")) { N(1); return vi((int64_t)length(a[0])); }
    if (IS("bytes_of")) {
        N(1); V s0 = display(a[0]); return buffer(BYTES, B(s0)->p, B(s0)->n);
    }
    if (IS("text_of")) { N(1); return textof(a[0]); }
    if (IS("read_file") || IS("read_bytes")) { N(1); return readfile(a[0], IS("read_file") ? STR : BYTES); }
    if (IS("write_file") || IS("write_bytes")) { N(2); return writefile(a[0], a[1]); }
    if (IS("append_file")) { N(2); return appendfile(a[0], a[1]); }
    if (IS("list_dir")) { N(1); return list_directory(a[0]); }
    if (IS("mkdir")) { N(1); return mkdir_tree(a[0]); }
    if (IS("remove")) { N(1); remove_tree(pathstr(a[0])); return unit(); }
    if (IS("exists")) {
        N(1); FILE *f = fopen(pathstr(a[0]), "rb"); if (f) fclose(f); return vb(f != NULL);
    }
    if (IS("get")) { N(2); return getv(a[0], a[1]); }
    if (IS("set")) { N(3); setv(a[0], a[1], a[2]); return unit(); }
    if (IS("push")) {
        N(2);
        if (a[0].tag == MAP) setv(a[0], a[1], a[1]); else put(a[0], a[1]);
        if (same(raw, "std::bytes::push")) return unit();
        return vi((int64_t)length(a[0]));
    }
    if (IS("pop")) {
        N(1); if (a[0].tag != LIST) fail("pop expects list");
        return L(a[0])->n ? L(a[0])->p[--L(a[0])->n] : unit();
    }
    if (IS("keys")) {
        N(1); if (a[0].tag != MAP) fail("keys expects map");
        V r = list(); for (size_t i = 0; i < M(a[0])->n; i++) put(r, M(a[0])->p[i].key); return r;
    }
    if (IS("has")) {
        N(2);
        if (a[0].tag == MAP) { int found; (void)map_pos(a[0], a[1], &found); return vb(found); }
        if (a[0].tag == LIST) {
            for (size_t i = 0; i < L(a[0])->n; i++) if (equal(L(a[0])->p[i], a[1])) return vb(1);
            return vb(0);
        }
        if (a[0].tag == STR && a[1].tag == STR) return vb(str_find(a[0], a[1], 0) != SIZE_MAX);
        return vb(0);
    }
    if (IS("del")) {
        N(2); if (a[0].tag != MAP) fail("del expects map");
        int found; size_t i = map_pos(a[0], a[1], &found); Map *m = M(a[0]);
        if (found) { memmove(m->p + i, m->p + i + 1, (m->n - i - 1) * sizeof(Pair)); m->n--; }
        return unit();
    }
    if (IS("slice")) { N(3); return slicev(a[0], integer(a[1]), integer(a[2])); }
    if (IS("concat")) {
        N(2);
        if (a[0].tag == BYTES && a[1].tag == BYTES) return joinbuf(a[0], a[1], BYTES);
        if (a[0].tag == LIST && a[1].tag == LIST) {
            V r = slicev(a[0], 0, (int64_t)length(a[0]));
            for (size_t i = 0; i < L(a[1])->n; i++) put(r, L(a[1])->p[i]);
            return r;
        }
        fail("concat requires containers of the same type");
    }
    if (IS("chars")) {
        N(1); return split_v(a[0], cs(""));
    }
    if (IS("ord")) { N(1); return vi(codepoint(a[0])); }
    if (IS("chr")) { N(1); return chr_v(integer(a[0])); }
    if (IS("trim")) { N(1); return trim_v(a[0]); }
    if (IS("split")) { N(2); return split_v(a[0], a[1]); }
    if (IS("join")) {
        N(2); if (a[0].tag != LIST || a[1].tag != STR) fail("join argument type mismatch");
        V r = cs("");
        for (size_t i = 0; i < L(a[0])->n; i++) {
            if (i) appendbuf(r, B(a[1])->p, B(a[1])->n);
            V v = display(L(a[0])->p[i]); appendbuf(r, B(v)->p, B(v)->n);
        }
        return r;
    }
    if (IS("find") || IS("contains") || IS("starts_with") || IS("ends_with")) {
        N(2); if (a[0].tag != STR || a[1].tag != STR) fail("find expects strings");
        if (IS("starts_with") || IS("ends_with")) return vb(string_test(a[0], a[1], IS("ends_with")));
        size_t i = str_find(a[0], a[1], 0);
        return IS("find") ? vi(i == SIZE_MAX ? -1 : (int64_t)i) : vb(i != SIZE_MAX);
    }
    if (IS("that") || IS("assert")) { N(1); if (!truth(a[0])) fail("assertion failed"); return unit(); }
    if (IS("eq")) { N(2); if (!equal(a[0], a[1])) fail("assertion failed"); return unit(); }
    if (IS("abs") || IS("min") || IS("max") || IS("clamp") || IS("pow") || IS("sqrt") || IS("gcd")) {
        if (IS("abs")) { N(1); int64_t x = integer(a[0]); return x < 0 ? arithmetic(9, vi(0), a[0]) : a[0]; }
        if (IS("min") || IS("max")) {
            N(2); int64_t x = integer(a[0]), y = integer(a[1]); return vi(IS("min") ? (x < y ? x : y) : (x > y ? x : y));
        }
        if (IS("clamp")) {
            N(3); int64_t x = integer(a[0]), lo = integer(a[1]), hi = integer(a[2]);
            if (lo > hi) fail("invalid clamp range"); return vi(x < lo ? lo : x > hi ? hi : x);
        }
        if (IS("pow")) {
            N(2); int64_t e = integer(a[1]); V r = vi(1), base = a[0];
            if (e < 0) fail("exponent must not be negative");
            while (e) { if (e & 1) r = arithmetic(10, r, base); e /= 2; if (e) base = arithmetic(10, base, base); }
            return r;
        }
        if (IS("gcd")) {
            N(2); int64_t x = integer(a[0]), y = integer(a[1]);
            if (x == INT64_MIN || y == INT64_MIN) fail("integer overflow");
            if (x < 0) x = -x; if (y < 0) y = -y;
            while (y) { int64_t t = x % y; x = y; y = t; } return vi(x);
        }
        if (IS("sqrt")) {
            N(1); int64_t x = integer(a[0]); if (x < 0) fail("sqrt argument must not be negative");
            uint64_t lo = 0, hi = 3037000500ULL;
            while (lo + 1 < hi) { uint64_t m = (lo + hi) / 2; if (m <= (uint64_t)x / m) lo = m; else hi = m; }
            return vi((int64_t)lo);
        }
    }
    fprintf(stderr, "unimplemented builtin %s\n", raw); exit(1);
#undef IS
#undef N
}
#endif
