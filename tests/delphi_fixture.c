// Extrait de la disposition RTTI Delphi, compilable avec MinGW en PE32 et PE32+.
typedef struct {
    const void* header[19];
    const void* methods[2];
} Table;

typedef struct __attribute__((packed)) {
    unsigned char kind;
    char name[6];
    const void* cls;
    const void* parent;
    unsigned short propCount;
    char unit[8];
} TypeInfo;

static const Table root = {.header = {[0] = root.methods, [8] = "\007TObject", [9] = (void*)16}};
static const void* parentVmt = root.methods;
static const TypeInfo modelInfo = {.kind = 7, .name = "\005TBook", .unit = "\006Models"};
static const TypeInfo viewInfo = {.kind = 7, .name = "\005TBook", .unit = "\005Views"};
static const Table model = {.header = {[0] = model.methods, [4] = &modelInfo, [8] = "\005TBook", [9] = (void*)32, [10] = &parentVmt}};
static const Table view = {.header = {[0] = view.methods, [4] = &viewInfo, [8] = "\005TBook", [9] = (void*)24, [10] = &parentVmt}};

// Le second mot est non nul pour détecter les lectures de 8 octets sur une cible 32 bits.
__declspec(dllexport) const void* delphiObject[2] = {model.methods, (void*)0x1234};
__declspec(dllexport) const void* delphiView = view.methods;

int main(void)
{
    return !delphiObject[0] || !delphiView;
}
