#include "Include.h"
#include "yara.h"
#include <filesystem>
#include <sstream>

namespace fs = std::filesystem;

std::vector<GenericRule> genericRules;

void addGenericRule(const std::string& name, const std::string& rule) {
    genericRules.push_back({ name, rule });
}

void compiler_error_callback(int error_level, const char* file_name, int line_number, const YR_RULE* rule, const char* message, void* user_data) {
    fprintf(stderr, "YARA Compiler ");
    switch (error_level) {
    case YARA_ERROR_LEVEL_ERROR:
        fprintf(stderr, "Error");
        break;
    case YARA_ERROR_LEVEL_WARNING:
        fprintf(stderr, "Warning");
        break;
    default:
        fprintf(stderr, "Message");
        break;
    }
    if (file_name) {
        fprintf(stderr, " in %s", file_name);
    }
    if (line_number > 0) {
        fprintf(stderr, "(%d)", line_number);
    }
    fprintf(stderr, ": %s\n", message);
}

int yara_callback(YR_SCAN_CONTEXT* context, int message, void* message_data, void* user_data) {
    if (message == CALLBACK_MSG_RULE_MATCHING) {
        YR_RULE* rule = (YR_RULE*)message_data;
        std::vector<std::string>* matched_rules_ptr = static_cast<std::vector<std::string>*>(user_data);
        if (matched_rules_ptr) {
            matched_rules_ptr->push_back(rule->identifier);
        }
    }
    return CALLBACK_CONTINUE;
}

void initializeGenericRules() {
    addGenericRule("Generic A", R"(
import "pe" 

rule A
{
    strings:
        $a = /clicker/i ascii wide
        $b = /autoclick/i ascii wide
        $c = /clicking/i ascii wide
        $d = /String Cleaner/i ascii wide
        $e = /double_click/i ascii wide
        $f = /Jitter Click/i ascii wide
        $g = /Butterfly Click/i ascii wide

    condition:
        pe.is_pe and
        filesize <= 41943040 and 
        any of them
}
)");

    addGenericRule("Specifics A", R"(
import "pe" 

rule sA
{
    strings:
        $a = /Exodus\.codes/i ascii wide
        $b = /slinky\.gg/i ascii wide
        $c = /slinkyhook\.dll/i ascii wide
        $d = /slinky_library\.dll/i ascii wide
        $e = /\[!\] Failed to find Vape jar/i ascii wide
        $f = /Vape Launcher/i ascii wide
        $g = /vape\.gg/i ascii wide
        $h = /C:\\Users\\PC\\Desktop\\Cleaner-main\\obj\\x64\\Release\\WindowsFormsApp3\.pdb/i ascii wide
        $i = /discord\.gg\/advantages/i ascii wide
        $j = /String cleaner/i ascii wide
        $k = /Open Minecraft, then try again\./i ascii wide
        $l = /The clicker code was done by Nightbot\. I skidded it :\)/i ascii wide
        $m = /PE injector/i ascii wide
        $n = /name="SparkCrack\.exe"/i ascii wide
        $o = /starlight v1\.0/i ascii wide
        $p = /Sapphire LITE Clicker/i ascii wide
        $q = /Striker\.exe/i ascii wide
        $r = /Cracked by Kangaroo/i ascii wide
        $s = /Monolith Lite/i ascii wide
        $t = /B\.fagg0t0/i ascii wide
        $u = /B\.fag0/i ascii wide
        $v = /\.\fag1/i ascii wide
        $w = /dream-injector/i ascii wide
        $x = /C:\\Users\\Daniel\\Desktop\\client-top\\x64\\Release\\top-external\.pdb/i ascii wide
        $y = /C:\\Users\\Daniel\\Desktop\\client-top\\x64\\Release\\top-internal\.pdb/i ascii wide
        $z = /UNICORN CLIENT/i ascii wide
        $aa = /Adding delay to Minecraft/i ascii wide
        $ab = /rightClickChk\.BackgroundImage/i ascii wide
        $ac = /UwU Client/i ascii wide
        $ad = /lithiumclient\.wtf/i ascii wide
        $ae = /breeze\.rip/i ascii wide
        $af = /breeze\.dll/i ascii wide
        $ag = /Failed injecting dll/i ascii wide
        $ah = /Breeze\.InjectScreen/i ascii wide
    condition:
        pe.is_pe and
        filesize <= 41943040 and
        any of them
}

rule sA2 
{
    strings:
        $420a = /\(A\^oYPTC\$ru/i ascii wide
        $420b = /\(AZHc/i ascii wide
        $420c = /\(@xO\]/i ascii wide
        $420d = /\(BvEH/i ascii wide
        $420e = /\(E8\[iFkDZW/i ascii wide
        $a = /\[Fox Clicker\]/i ascii wide
        $b = /Fox Clicker sucefully destructed/i ascii wide
        $c = /MoonDLL\.pdb/i ascii wide
        $d = /C\s+Prefetch" & del  & del "PROCES\*" "PROCESSHAC\*\.pf" & cd "Prefetch">/i ascii wide
        $e = /Autoclicker->/i ascii wide
        $f = /Set autoclicker toggle key \(It's can be a mouse button\) ->/i ascii wide
        $g = /rea de Trabalho\\Copy \.text\\Copy dll for test\\x64\\Release\\Copy dll for test\.pdb/i ascii wide
        $h = /C:\\Users\\usuario 2\\Desktop\\ProductsXRC\\FF\\x64\\Release\\FF\.pdb/i ascii wide
        $i = /ChamsEx\.dll/i ascii wide
        $j = /C:\\Users\\delea\\Desktop\\ChamsEx\\x64\\Release\\ChamsEx\.pdb/i ascii wide
        $k = /C:\\Users\\Admin\\Desktop\\Proj zJhery 2024\\Chams Z\\x64\\Release\\Chams Z\.pdb/i ascii wide
        $l = /Chams Z\.dll/i ascii wide
        $m = /E:\\External Esp\\out\\build\\x64-Release\\ShaderDumper\.pdb/i ascii wide
    condition:
        pe.is_pe and
        filesize <= 41943040 and
        (
            ($420a and $420b and $420c and $420d and $420e) or
            any of ($a, $b, $c, $d, $e, $f, $g, $h, $i, $j, $k, $l, $m)
        )
}
)");

    addGenericRule("Specifics B", R"(
import "pe"   
import "hash" 

rule sB
{
    condition:
        pe.is_pe and
        filesize <= 41943040 and
        (
            for any i in (0..pe.number_of_sections - 1): (
                pe.sections[i].name == ".entropy"
            )
            or
            pe.imphash() == "5f107e54a521060c04dbd90fd887adf7"
            or
            pe.imphash() == "aa7790079e5da97cfab7bf84d8bc295b"
            or
            pe.imphash() == "d1c1dbbd3f23a12ffe26914c72391cde"
            or
            hash.sha256(0, filesize) == "5162a3101ea8dc1c5bb279c9f309f3b0812f2a52f924bfc0f740b6841a482d92"
            or
            pe.imphash() == "e8683344c062a25ad596998d6e330aa3"
            or
            pe.imphash() == "44d75df94948c82a9a51703a0005909e"
            or
            hash.sha256(0, filesize) == "0b93c4e745c4e56ad68bd59a71e1388ab2f26b3ed770bbd100a46afb6cb46888"
            or
            pe.imphash() == "a1d59f0e7891efc2a3b665461a4b67a1"
            or
            hash.sha256(0, filesize) == "7ab74d984e8dbebb3072cf372246f59d16cd2fe5fdc2e19e7840e9916399e4b1"
            or
            pe.imphash() == "7203c22e976b248d0475ba92696fa834"
            or
            hash.sha256(0, filesize) == "6095b8e7ae96f4eec6962d19bbf3d32ea89975e7a0e0751d2e3e6179be28b577"
            or
            pe.imphash() == "55e0ad45fc5db829b9166a067b32b220"
            or
            hash.sha256(0, filesize) == "285bd560ee6ee5bf2eea338b2a28f55640ccbbf739426651c3f0dbf04b078b27"
            or
            pe.imphash() == "a17200048f6255c792a0b2261dfeb649"
            or
            hash.sha256(0, filesize) == "35988c813f6338509c9e5ebc59d67899ea6c384e7c835fd04756c8ee00aa5111"
            or
            pe.imphash() == "54217d8bafd72046236fc3f60687a358"
            or
            hash.sha256(0, filesize) == "c8631b4d4769566d79f4173923679c26b13ac0cfc2cf13d7d18ff0ff46b2812d"
            or
            pe.imphash() == "63fd5838d718ad0814072dcb6990cee8"
            or
            hash.sha256(0, filesize) == "52b21621fd45a6072488369f44b1fcb84ba35fe803b856a881f3ba14e100399d"
        )
}
)");

    addGenericRule("Generic A2s", R"(
import "pe"     
import "dotnet" 

rule A2
{
    condition:
        pe.is_pe and
        not dotnet.is_dotnet and 
        filesize <= 41943040 and
        (
            (
                pe.imports("user32.dll", "mouse_event") or
                pe.imports("user32.dll", "SendInput") or
                pe.imports("user32.dll", "SetCursorPos") or
                pe.imports("user32.dll", "SendMessageA") or
                pe.imports("user32.dll", "SendMessageW") or
                pe.imports("user32.dll", "PostMessageA") or
                pe.imports("user32.dll", "PostMessageW")
            ) and
            (
                pe.imports("user32.dll", "GetAsyncKeyState") or
                pe.imports("user32.dll", "GetKeyState")
            )
        )
}

rule A3
{
strings:
    $func1 = "mouse_event"
    $func2 = "SendInput"
    $func3 = "SetCursorPos"
    $func4 = "SendMessageA"
    $func5 = "SendMessageW"
    $func6 = "PostMessageA"
    $func7 = "PostMessageW"
    $func8 = "GetAsyncKeyState"
    $func9 = "GetKeyState"

condition:
    pe.is_pe and
    dotnet.is_dotnet and 
    filesize <= 41943040 and
    (
        (
            (
                $func1 or
                $func2 or
                $func3 or
                $func4 or
                $func5 or
                $func6 or
                $func7
            )
        ) and
        (
            (
                $func8 or
                $func9
            )
        )
    )
}
)");

    addGenericRule("Generic B", R"(
import "pe"   
import "math" 

rule B 
{
    condition:
        pe.is_pe and
        filesize <= 41943040 and
        pe.number_of_sections >= 4 and
        pe.sections[1].name == ".rsrc" and
        pe.sections[2].name == ".idata" and
        math.entropy(pe.sections[0].raw_data_offset, pe.sections[0].raw_data_size) >= 7.5 and
        for any i in (3..pe.number_of_sections - 1) : (
            pe.entry_point >= pe.sections[i].virtual_address and
            pe.entry_point < pe.sections[i].virtual_address + pe.sections[i].virtual_size
        )
}
)");

    addGenericRule("Generic B2", R"(
import "pe" 

rule B2 
{
    condition:
        pe.is_pe and
        filesize <= 41943040 and
        pe.number_of_sections > 0 and
        for any i in (0..pe.number_of_sections - 1): (
            pe.sections[i].name == ".themida" or
            pe.sections[i].name == ".winlice" or 
            pe.sections[i].name == ".boot" 
        )
}
)");

    addGenericRule("Generic B3", R"(
import "pe" 

rule B3 
{
    condition:
        pe.is_pe and
        filesize <= 41943040 and
        pe.number_of_sections > 0 and
        for any i in (0..pe.number_of_sections - 1): (
            pe.sections[i].name == ".UPX1" or
            pe.sections[i].name == ".UPX0" or
            pe.sections[i].name == ".UPX2" 
        )
}
)");

    addGenericRule("Generic B4", R"(
import "pe" 

rule B4 
{
    condition:
        pe.is_pe and
        filesize <= 41943040 and
        pe.number_of_sections > 0 and
        for any i in (0..pe.number_of_sections - 1): (
            pe.sections[i].name == ".vlizer" or 
            pe.sections[i].name == ".v-lizer" 
        )
}
)");

    addGenericRule("Generic B5", R"(
import "pe" 

rule B5 
{
    condition:
        pe.is_pe and
        filesize <= 41943040 and
        pe.number_of_sections > 0 and
        for any i in (0..pe.number_of_sections - 1): (
            pe.sections[i].name == ".idata  " or 
            pe.sections[i].name == ".ird0" or
            pe.sections[i].name == ".ird1"
        )
}
)");

    addGenericRule("Generic B6", R"(
import "pe" 

rule B6 
{
    condition:
        pe.is_pe and
        filesize <= 41943040 and
        pe.number_of_sections > 0 and
        for any i in (0..pe.number_of_sections - 1): (
            pe.sections[i].name == ".MPRESS2" or
            pe.sections[i].name == ".MPRESS1" or
            pe.sections[i].name == ".MPRESS"
        )
}
)");

    addGenericRule("Generic B7", R"(
import "pe" 

rule B7 
{
    condition:
        pe.is_pe and
        filesize <= 41943040 and
        pe.number_of_sections > 0 and
        for any i in (0..pe.number_of_sections - 1): (
            pe.sections[i].name == ".vmp0" or
            pe.sections[i].name == ".vmp1" or
            pe.sections[i].name == ".vmp2" or
            pe.sections[i].name == ".vmp" or
            pe.sections[i].name == ".vroom0" or
            pe.sections[i].name == ".vroom1" or 
            pe.sections[i].name == ".urafuck" or 
            pe.sections[i].name == ".luvsy0" or 
            pe.sections[i].name == ".luvsy1" 
        )
}
)");

    addGenericRule("Generic C", R"(
import "pe" 

rule C
{
    strings:
        $module_string = "<Module>" ascii
        $unicode_termination_msg = "Program will be terminated." wide
    condition:
        pe.is_pe and
        filesize <= 41943040 and
        $module_string in (0 .. filesize) and 
        (
            $unicode_termination_msg in (0 .. filesize) or
            (
                (pe.number_of_sections >= 2) and 
                for any i in (0 .. pe.number_of_sections - 2) : ( 
                    pe.sections[i].name == pe.sections[i + 1].name
                )
            )
        )
}
)");

    addGenericRule("Generic D", R"(
import "pe" 

rule D
{
    strings:
        $SuppressIldasmAttribute = "SuppressIldasmAttribute" ascii

    condition:
        pe.is_pe and
        filesize <= 41943040 and
        pe.data_directories[pe.IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].virtual_address != 0 and 
        pe.number_of_sections >= 3 and
        $SuppressIldasmAttribute 
}
)");

    addGenericRule("Generic E", R"(
import "pe" 

rule E
{
    strings:
        $a = /ObfuscatedByGoliath/i ascii wide
        $b = /NUITKA_ONEFILE_PARENT/i ascii wide
        $c = /DotNetPatcherPackerAttribute/i ascii wide
        $d = /DotNetPatcherObfuscatorAttribute/i ascii wide
        $e = /dotNetProtector/i ascii wide
        $f = /This assembly is protected by an unregistered version of Eziriz's "\.NET Reactor"! This assembly won't further work\./i ascii wide
        $g = /SmartAssembly\.HouseOfCards/i ascii wide
        $h = /Powered by SmartAssembly/i ascii wide
        $i = /ILProtector Signature Begin/i ascii wide
        $j = /ILProtector Signature End/i ascii wide
        $k = /ILProtector/i ascii wide
        $l = /ConfuserEx/i ascii wide
        $m = /ConfusedByAttribute/i ascii wide
        $n = /BabelAttribute/i ascii wide
        $o = /BabelObfuscatorAttribute/i ascii wide
        $p = /YanoAttribute/i ascii wide
        $q = /Click to break in debugger!/i ascii wide
        $r = /ICryptoTransform/i ascii wide 
        $s = /PyInstaller/i ascii wide
        $t = / pyi_win32_utils_to_utf8/i ascii wide
    condition:
        pe.is_pe and
        filesize <= 41943040 and
        any of them
}
)");

    addGenericRule("Generic F", R"(
import "pe"     
import "math"   
import "dotnet" 

rule F
{
    strings:
        $ignore1 = "C:\\b\\build\\slave\\win\\build\\src\\out\\Release\\gcapi_dll.dll.pdb" wide ascii
        $ignore2 = "Software\\Google\\GCAPITemp" wide ascii
        $ignore3 = "gcapi_dll.dll" wide ascii

    condition:
        pe.is_pe and
        filesize <= 41943040 and
        pe.section_index(".text") >= 0 and 
        pe.sections[pe.section_index(".text")].raw_data_size > 0 and
        math.entropy(
            pe.sections[pe.section_index(".text")].raw_data_offset,
            pe.sections[pe.section_index(".text")].raw_data_size
        ) > 6.5
        and not ( $ignore1 and $ignore2 and $ignore3 )
}

rule F2
{
    condition:
        pe.is_pe and
        filesize <= 41943040 and
        pe.number_of_sections >= 8 and 
        math.entropy(pe.sections[7].raw_data_offset, pe.sections[7].raw_data_size) > 7.5
}

rule F3
{
    condition:
        pe.is_pe and
        filesize <= 41943040 and
        for any section_item in pe.sections : ( 
            section_item.raw_data_size > 0 and
            math.entropy(section_item.raw_data_offset, section_item.raw_data_size) > 7.5
        )
}

rule F4
{
    condition:
        pe.is_pe and
        filesize <= 41943040 and
        pe.overlay.size > 0 and
        math.entropy(
            pe.overlay.offset,
            pe.overlay.size
        ) > 7.5
}

rule F5
{
    condition:
        dotnet.is_dotnet and 
        filesize <= 41943040 and
        (dotnet.number_of_streams > 0) and 
        for any i in (0..dotnet.number_of_streams - 1): 
            (
                (dotnet.streams[i].name == "#EncryptedStrings" or dotnet.streams[i].name == "#StrEnc") and
                dotnet.streams[i].size < 1000 and 
                (dotnet.streams[i].size > 0 and math.entropy(dotnet.streams[i].offset, dotnet.streams[i].size) > 7.0) 

            )
}

rule F6
{
    condition:

        uint16(0) == 0x5a4d and uint32(uint32(0x3C)) == 0x00004550 and 
        math.entropy(0, filesize) >= 7.1 and
        math.entropy(0, filesize) < 7.62
}

rule F7
{
    condition:
        uint16(0) == 0x5a4d and uint32(uint32(0x3C)) == 0x00004550 and 
        math.entropy(0, filesize) >= 7.62
}
)");

    addGenericRule("Generic G", R"(
import "pe" 

rule G
{
    condition:
        pe.is_pe and
        filesize < 41943040 and
        (
            (
                pe.imports("kernel32.dll", "CreateRemoteThread") or
                pe.imports("kernel32.dll", "CreateThread") or
                pe.imports("ntdll.dll",   "NtCreateThreadEx") or
                pe.imports("kernel32.dll", "QueueUserAPC")
            )
            and
            (
                pe.imports("kernel32.dll", "WriteProcessMemory") or
                pe.imports("ntdll.dll",    "NtWriteVirtualMemory")
            )
            and
            (
                pe.imports("kernel32.dll", "OpenProcess") or
                pe.imports("kernel32.dll", "VirtualAllocEx") or
                pe.imports("kernel32.dll", "VirtualProtectEx") or
                pe.imports("kernel32.dll", "OpenThread")
            )
        )
}

rule G2
{
    condition:
        pe.is_pe and
        filesize < 41943040 and
        (
            (
                (
                    pe.imports("kernel32.dll", "CreateProcessA") or
                    pe.imports("kernel32.dll", "CreateProcessW")
                )
                and
                (
                    pe.imports("kernel32.dll", "WriteProcessMemory") or
                    pe.imports("ntdll.dll",   "NtWriteVirtualMemory")
                )
                and
                (
                    pe.imports("kernel32.dll", "SetThreadContext") or
                    pe.imports("kernel32.dll", "GetThreadContext") or
                    pe.imports("kernel32.dll", "ResumeThread")
                )
                and
                (
                    pe.imports("kernel32.dll", "VirtualAllocEx") or
                    pe.imports("kernel32.dll", "VirtualProtect") or 
                    pe.imports("kernel32.dll", "VirtualProtectEx")
                )
            )
            or
            (
                (
                    pe.imports("kernel32.dll", "CreateFileMappingA") or
                    pe.imports("kernel32.dll", "CreateFileMappingW") or
                    pe.imports("ntdll.dll",    "NtCreateSection")
                )
                and
                (
                    pe.imports("kernel32.dll", "MapViewOfFile") or
                    pe.imports("ntdll.dll",    "NtMapViewOfSection")
                )
                and
                (
                    pe.imports("kernel32.dll", "CreateProcessA") or
                    pe.imports("kernel32.dll", "CreateProcessW")
                )
            )
        )
}

rule G3
{
    condition:
        pe.is_pe and
        filesize < 41943040 and
        (
            (
                pe.imports("user32.dll", "SetWindowsHookExA") or
                pe.imports("user32.dll", "SetWindowsHookExW")
            )
            and
            (
                pe.imports("kernel32.dll", "LoadLibraryA") or
                pe.imports("kernel32.dll", "LoadLibraryW") or
                pe.imports("kernel32.dll", "LoadLibraryExA") or
                pe.imports("kernel32.dll", "LoadLibraryExW")
            )
        )
}

rule G4
{
    condition:
        pe.is_pe and
        filesize < 41943040 and
        (
            (
                pe.imports("kernel32.dll", "CreateToolhelp32Snapshot") and
                (
                    pe.imports("kernel32.dll", "Process32FirstW") or 
                    pe.imports("kernel32.dll", "Process32NextW") or
                    pe.imports("kernel32.dll", "Process32First") or 
                    pe.imports("kernel32.dll", "Process32Next")
                )
            )
            or
            (
                pe.imports("SHELL32.dll", "ShellExecuteA") or
                pe.imports("SHELL32.dll", "ShellExecuteW")
            )
        )
}
)");
}

static std::wstring utf8_to_wstring(const std::string& s) {
    if (s.empty()) return {};
    int len = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring ws(len, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), &ws[0], len);
    return ws;
}

bool scan_with_yara(const std::string& path,
    std::vector<std::string>& matched_rules,
    YR_RULES* rules)
{
    if (!rules)
        return false;

    matched_rules.clear();
    std::wstring wpath = utf8_to_wstring(path);

    HANDLE hFile = CreateFileW(
        wpath.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr
    );

    if (hFile == INVALID_HANDLE_VALUE)
        return false;

    LARGE_INTEGER filesize;
    if (!GetFileSizeEx(hFile, &filesize) || filesize.QuadPart > SIZE_MAX) {
        CloseHandle(hFile);
        return false;
    }

    size_t size = static_cast<size_t>(filesize.QuadPart);
    auto buffer = std::make_unique<BYTE[]>(size);

    DWORD bytesRead = 0;
    BOOL ok = ReadFile(hFile, buffer.get(), (DWORD)size, &bytesRead, nullptr);
    CloseHandle(hFile);

    if (!ok || bytesRead != size)
        return false;

    int result = yr_rules_scan_mem(
        rules,
        buffer.get(),
        size,
        SCAN_FLAGS_FAST_MODE,
        yara_callback,
        &matched_rules,
        0
    );

    return !matched_rules.empty();
}

void initializateCustomRules() {
    std::string ownDirectory = getOwnDirectory();

    for (const auto& entry : fs::directory_iterator(ownDirectory)) {
        if (entry.is_regular_file() && entry.path().extension() == ".yar") {
            std::string filePath = entry.path().string();

            printf("Found and processing custom rule file: %s\n", filePath.c_str());

            std::ifstream file(entry.path());
            if (!file.is_open()) {
                fprintf(stderr, "Failed to open custom rule file: %s\n", filePath.c_str());
                continue;
            }

            std::stringstream buffer;
            buffer << file.rdbuf();
            std::string ruleContent = buffer.str();

            if (ruleContent.empty()) {
                fprintf(stderr, "Custom rule file is empty: %s\n", filePath.c_str());
                continue;
            }

            YR_COMPILER* validation_compiler = nullptr;
            if (yr_compiler_create(&validation_compiler) != ERROR_SUCCESS) {
                fprintf(stderr, "Failed to create YARA compiler for validating rule file: %s\n", filePath.c_str());
                continue;
            }

            yr_compiler_set_callback(validation_compiler, compiler_error_callback, nullptr);

            int compile_errors = yr_compiler_add_string(validation_compiler, ruleContent.c_str(), entry.path().filename().string().c_str());

            yr_compiler_destroy(validation_compiler);

            if (compile_errors == 0) {
                std::string ruleName = entry.path().stem().string();
                addGenericRule(ruleName, ruleContent);
                printf("Successfully validated and queued custom rule: %s\n", ruleName.c_str());
            }
            else {
                fprintf(stderr, "Failed to compile/validate YARA rule from file: %s. Errors: %d. Rule not added.\n", filePath.c_str(), compile_errors);
            }
        }
    }
}
