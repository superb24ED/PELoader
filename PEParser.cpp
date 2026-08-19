#include "stdafx.h"
#include "PEParser.h"

/////////////////////////////////////////////////////////////////////////////
// PEParser.cpp — PE 解析器实现
// 解析流程：
//   1. CreateFile/ReadFile 把整个 PE 文件读入内存（字节数组）
//   2. 校验 DOS 头（MZ 签名）→ 填充 vecDOSHeader
//   3. 通过 e_lfanew 跳到 NT Headers → 校验 PE\0\0 签名
//   4. 读 OptionalHeader 的 Magic 区分 PE32 (0x10B) 与 PE32+ (0x20B)
//   5. 填充 COFF File Header → vecFileHeader
//   6. 填充 Optional Header (32/64位分开处理) → vecOptionalHeader
//   7. 读取节表 (Section Table) → vecSections
//   8. 遍历 16 个数据目录 → vecDataDirectories
//   9. 读取 IDT (Import Directory Table)，解析每个 DLL 的 INT → vecImports
//  10. 读取 EAT (Export Directory Table)，关联 AddressOfNames/Ordinals → exportInfo
//  所有指针偏移都做文件大小边界校验，防止畸形 PE 造成越界读取崩溃。
/////////////////////////////////////////////////////////////////////////////

CPEParser::CPEParser()
{
}

CPEParser::~CPEParser()
{
}

// 格式化 32 位整数为 "0x%0<width>X" 的 CString（前导零对齐宽度）
CString CPEParser::FormatHex(DWORD dwValue, int nWidth)
{
    CString str;
    str.Format(_T("0x%0*X"), nWidth, dwValue);
    return str;
}

// 格式化 64 位整数为 "0x%0<width>I64X" 的 CString
CString CPEParser::FormatHex64(ULONGLONG ullValue, int nWidth)
{
    CString str;
    str.Format(_T("0x%0*I64X"), nWidth, ullValue);
    return str;
}

// 把 IMAGE_FILE_HEADER.Machine (WORD) 映射为人类可读的 CPU 架构名
CString CPEParser::MachineToString(WORD wMachine)
{
    switch (wMachine)
    {
    case IMAGE_FILE_MACHINE_I386:     return _T("x86 (Intel 386)");
    case IMAGE_FILE_MACHINE_AMD64:    return _T("x64 (AMD64)");
    case IMAGE_FILE_MACHINE_IA64:     return _T("IA64 (Intel Itanium)");
    case IMAGE_FILE_MACHINE_ARM:      return _T("ARM Little-Endian");
    case IMAGE_FILE_MACHINE_ARM64:    return _T("ARM64 Little-Endian");
    case IMAGE_FILE_MACHINE_THUMB:    return _T("ARM Thumb/Thumb-2");
    case IMAGE_FILE_MACHINE_UNKNOWN:  return _T("Unknown");
    default:
        {
            CString str;
            str.Format(_T("Unknown (0x%04X)"), wMachine);
            return str;
        }
    }
}

// 把 IMAGE_OPTIONAL_HEADER.Magic 映射为 "PE32 (32位)" / "PE32+ (64位)"
CString CPEParser::MagicToString(WORD wMagic)
{
    switch (wMagic)
    {
    case IMAGE_NT_OPTIONAL_HDR32_MAGIC: return _T("PE32 (32位)");
    case IMAGE_NT_OPTIONAL_HDR64_MAGIC: return _T("PE32+ (64位)");
    case IMAGE_ROM_OPTIONAL_HDR_MAGIC:  return _T("ROM Image");
    default:
        {
            CString str;
            str.Format(_T("Unknown (0x%04X)"), wMagic);
            return str;
        }
    }
}

// 把 IMAGE_FILE_HEADER.Characteristics 位标志拆拼为 "FLAG1 | FLAG2"
// 覆盖全部 15 个标准位，便于查看 DLL / EXECUTABLE / DEBUG_STRIPPED 等关键属性
CString CPEParser::CharacteristicsToString(DWORD dwChars)
{
    CString strResult;
    struct { DWORD flag; LPCTSTR name; } flags[] = {
        { IMAGE_FILE_RELOCS_STRIPPED,        _T("RELOCS_STRIPPED") },
        { IMAGE_FILE_EXECUTABLE_IMAGE,       _T("EXECUTABLE_IMAGE") },
        { IMAGE_FILE_LINE_NUMS_STRIPPED,     _T("LINE_NUMS_STRIPPED") },
        { IMAGE_FILE_LOCAL_SYMS_STRIPPED,    _T("LOCAL_SYMS_STRIPPED") },
        { IMAGE_FILE_AGGRESIVE_WS_TRIM,      _T("AGGRESIVE_WS_TRIM") },
        { IMAGE_FILE_LARGE_ADDRESS_AWARE,    _T("LARGE_ADDRESS_AWARE") },
        { IMAGE_FILE_BYTES_REVERSED_LO,      _T("BYTES_REVERSED_LO") },
        { IMAGE_FILE_32BIT_MACHINE,          _T("32BIT_MACHINE") },
        { IMAGE_FILE_DEBUG_STRIPPED,         _T("DEBUG_STRIPPED") },
        { IMAGE_FILE_REMOVABLE_RUN_FROM_SWAP,_T("REMOVABLE_RUN_FROM_SWAP") },
        { IMAGE_FILE_NET_RUN_FROM_SWAP,      _T("NET_RUN_FROM_SWAP") },
        { IMAGE_FILE_SYSTEM,                 _T("SYSTEM") },
        { IMAGE_FILE_DLL,                    _T("DLL") },
        { IMAGE_FILE_UP_SYSTEM_ONLY,         _T("UP_SYSTEM_ONLY") },
        { IMAGE_FILE_BYTES_REVERSED_HI,      _T("BYTES_REVERSED_HI") }
    };
    for (auto& f : flags)
    {
        if (dwChars & f.flag)
        {
            if (!strResult.IsEmpty()) strResult += _T(" | ");
            strResult += f.name;
        }
    }
    if (strResult.IsEmpty()) strResult = _T("(无)");
    return strResult;
}

// Optional Header 的 Subsystem 字段：运行时需要的 Windows 子系统类型
// 常见值：GUI = 窗口程序、CUI = 控制台、Native = 驱动/原生程序
CString CPEParser::SubsystemToString(WORD wSubsystem)
{
    switch (wSubsystem)
    {
    case IMAGE_SUBSYSTEM_UNKNOWN:                 return _T("Unknown");
    case IMAGE_SUBSYSTEM_NATIVE:                  return _T("Native (驱动/系统)");
    case IMAGE_SUBSYSTEM_WINDOWS_GUI:             return _T("Windows GUI");
    case IMAGE_SUBSYSTEM_WINDOWS_CUI:             return _T("Windows CUI (控制台)");
    case IMAGE_SUBSYSTEM_OS2_CUI:                 return _T("OS/2 CUI");
    case IMAGE_SUBSYSTEM_POSIX_CUI:               return _T("POSIX CUI");
    case IMAGE_SUBSYSTEM_WINDOWS_CE_GUI:          return _T("Windows CE GUI");
    case IMAGE_SUBSYSTEM_EFI_APPLICATION:         return _T("EFI Application");
    case IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER: return _T("EFI Boot Service Driver");
    case IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER:      return _T("EFI Runtime Driver");
    case IMAGE_SUBSYSTEM_EFI_ROM:                 return _T("EFI ROM Image");
    case IMAGE_SUBSYSTEM_XBOX:                    return _T("Xbox");
    case IMAGE_SUBSYSTEM_WINDOWS_BOOT_APPLICATION:return _T("Windows Boot Application");
    default:
        {
            CString str;
            str.Format(_T("Unknown (0x%04X)"), wSubsystem);
            return str;
        }
    }
}

// DllCharacteristics：现代 Windows 安全/加载器行为位
// 包括：DYNAMIC_BASE(ASLR)、NX_COMPAT(DEP)、GUARD_CF(CFG)、APPCONTAINER(AppContainer) 等
CString CPEParser::DllCharacteristicsToString(WORD wChars)
{
    CString strResult;
    struct { WORD flag; LPCTSTR name; } flags[] = {
        { IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA,       _T("HIGH_ENTROPY_VA") },
        { IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE,          _T("DYNAMIC_BASE (ASLR)") },
        { IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY,       _T("FORCE_INTEGRITY") },
        { IMAGE_DLLCHARACTERISTICS_NX_COMPAT,             _T("NX_COMPAT (DEP)") },
        { IMAGE_DLLCHARACTERISTICS_NO_ISOLATION,          _T("NO_ISOLATION") },
        { IMAGE_DLLCHARACTERISTICS_NO_SEH,                _T("NO_SEH") },
        { IMAGE_DLLCHARACTERISTICS_NO_BIND,               _T("NO_BIND") },
        { IMAGE_DLLCHARACTERISTICS_APPCONTAINER,          _T("APPCONTAINER") },
        { IMAGE_DLLCHARACTERISTICS_WDM_DRIVER,            _T("WDM_DRIVER") },
        { IMAGE_DLLCHARACTERISTICS_GUARD_CF,              _T("GUARD_CF") },
        { IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE, _T("TERMINAL_SERVER_AWARE") }
    };
    for (auto& f : flags)
    {
        if (wChars & f.flag)
        {
            if (!strResult.IsEmpty()) strResult += _T(" | ");
            strResult += f.name;
        }
    }
    if (strResult.IsEmpty()) strResult = _T("(无)");
    return strResult;
}

// IMAGE_DATA_DIRECTORY[0..15] 固定 16 个索引 → 中英文名，顺序与 winnt.h 完全一致
CString CPEParser::DataDirectoryIndexToString(int nIndex)
{
    static LPCTSTR names[] = {
        _T("导出表 (Export Table)"),
        _T("导入表 (Import Table)"),
        _T("资源表 (Resource Table)"),
        _T("异常表 (Exception Table)"),
        _T("证书表 (Certificate Table)"),
        _T("基址重定位表 (Base Relocation Table)"),
        _T("调试数据 (Debug)"),
        _T("架构数据 (Architecture)"),
        _T("全局指针 (Global Ptr)"),
        _T("TLS表 (Thread Local Storage)"),
        _T("加载配置表 (Load Config)"),
        _T("绑定导入 (Bound Import)"),
        _T("IAT (Import Address Table)"),
        _T("延迟导入 (Delay Import)"),
        _T("COM描述符 (COM Descriptor)"),
        _T("保留 (Reserved)")
    };
    if (nIndex >= 0 && nIndex < 16) return names[nIndex];
    return _T("Unknown");
}

// 节表 IMAGE_SECTION_HEADER.Characteristics（40+ 位标志）
// 拆拼为 ", " 分隔字符串，保留 ALIGN、读写执行、CODE/DATA、DISCARDABLE 等属性
CString CPEParser::SectionCharacteristicsToString(DWORD dwChars)
{
    CString strResult;
    struct { DWORD flag; LPCTSTR name; } flags[] = {
        { IMAGE_SCN_TYPE_NO_PAD,            _T("TYPE_NO_PAD") },
        { IMAGE_SCN_CNT_CODE,               _T("CODE") },
        { IMAGE_SCN_CNT_INITIALIZED_DATA,   _T("INITIALIZED_DATA") },
        { IMAGE_SCN_CNT_UNINITIALIZED_DATA, _T("UNINITIALIZED_DATA") },
        { IMAGE_SCN_LNK_OTHER,              _T("LNK_OTHER") },
        { IMAGE_SCN_LNK_INFO,               _T("LNK_INFO") },
        { IMAGE_SCN_LNK_REMOVE,             _T("LNK_REMOVE") },
        { IMAGE_SCN_LNK_COMDAT,             _T("LNK_COMDAT") },
        { IMAGE_SCN_NO_DEFER_SPEC_EXC,      _T("NO_DEFER_SPEC_EXC") },
        { IMAGE_SCN_GPREL,                  _T("GPREL") },
        { IMAGE_SCN_MEM_PURGEABLE,          _T("MEM_PURGEABLE") },
        { IMAGE_SCN_MEM_16BIT,              _T("MEM_16BIT") },
        { IMAGE_SCN_MEM_LOCKED,             _T("MEM_LOCKED") },
        { IMAGE_SCN_MEM_PRELOAD,            _T("MEM_PRELOAD") },
        { IMAGE_SCN_ALIGN_1BYTES,           _T("ALIGN_1") },
        { IMAGE_SCN_ALIGN_2BYTES,           _T("ALIGN_2") },
        { IMAGE_SCN_ALIGN_4BYTES,           _T("ALIGN_4") },
        { IMAGE_SCN_ALIGN_8BYTES,           _T("ALIGN_8") },
        { IMAGE_SCN_ALIGN_16BYTES,          _T("ALIGN_16") },
        { IMAGE_SCN_ALIGN_32BYTES,          _T("ALIGN_32") },
        { IMAGE_SCN_ALIGN_64BYTES,          _T("ALIGN_64") },
        { IMAGE_SCN_ALIGN_128BYTES,         _T("ALIGN_128") },
        { IMAGE_SCN_ALIGN_256BYTES,         _T("ALIGN_256") },
        { IMAGE_SCN_ALIGN_512BYTES,         _T("ALIGN_512") },
        { IMAGE_SCN_ALIGN_1024BYTES,        _T("ALIGN_1024") },
        { IMAGE_SCN_ALIGN_2048BYTES,        _T("ALIGN_2048") },
        { IMAGE_SCN_ALIGN_4096BYTES,        _T("ALIGN_4096") },
        { IMAGE_SCN_ALIGN_8192BYTES,        _T("ALIGN_8192") },
        { IMAGE_SCN_LNK_NRELOC_OVFL,        _T("LNK_NRELOC_OVFL") },
        { IMAGE_SCN_MEM_DISCARDABLE,        _T("DISCARDABLE") },
        { IMAGE_SCN_MEM_NOT_CACHED,         _T("NOT_CACHED") },
        { IMAGE_SCN_MEM_NOT_PAGED,          _T("NOT_PAGED") },
        { IMAGE_SCN_MEM_SHARED,             _T("SHARED") },
        { IMAGE_SCN_MEM_EXECUTE,            _T("EXECUTE") },
        { IMAGE_SCN_MEM_READ,               _T("READ") },
        { IMAGE_SCN_MEM_WRITE,              _T("WRITE") }
    };
    for (auto& f : flags)
    {
        if (dwChars & f.flag)
        {
            if (!strResult.IsEmpty()) strResult += _T(", ");
            strResult += f.name;
        }
    }
    if (strResult.IsEmpty()) strResult = _T("(无)");
    return strResult;
}

/////////////////////////////////////////////////////////////////////////////
// RVAtoFOA — PE 解析最关键的地址转换函数
// 原理：RVA 是"相对 ImageBase 的虚拟地址"，节在磁盘和内存中的对齐方式可能不同
//       (SectionAlignment vs FileAlignment)，因此必须找到 RVA 对应的节再换算。
// 容错：找不到匹配节时，如果 RVA 本身小于文件大小就直接作为 FOA 返回（兼容某些
//       手工对齐的 PE / 加壳程序把目录直接放在头附近、无对应节覆盖的情况）。
// 边界：最终 FOA 须 < dwFileSize，否则判定为越界（返回 0，由调用方跳过解析）。
/////////////////////////////////////////////////////////////////////////////
DWORD CPEParser::RVAtoFOA(DWORD dwRVA, PIMAGE_SECTION_HEADER pSections, WORD wNumberOfSections, DWORD dwFileSize)
{
    if (dwRVA == 0) return 0;

    for (WORD i = 0; i < wNumberOfSections; i++)
    {
        DWORD dwSecStart = pSections[i].VirtualAddress;
        DWORD dwSecSize  = pSections[i].Misc.VirtualSize;
        if (dwSecSize == 0) dwSecSize = pSections[i].SizeOfRawData;

        if (dwRVA >= dwSecStart && dwRVA < dwSecStart + dwSecSize)
        {
            DWORD dwOffset = dwRVA - dwSecStart;
            DWORD dwFOA = pSections[i].PointerToRawData + dwOffset;
            if (dwFOA < dwFileSize) return dwFOA;
        }
    }
    // 有些RVA直接等于FOA（文件对齐=节对齐时），回退返回
    if (dwRVA < dwFileSize) return dwRVA;
    return 0;
}

/////////////////////////////////////////////////////////////////////////////
// ParseFile — 解析器主流程
// 策略：先把整个 PE 文件完整读到 BYTE[] 中（方便按字节偏移任意访问），
//       然后严格按 PE 规范逐步解析，任何越界/非法签名都立即退出并写入 strErrorMsg。
// 注意：对 char* 字符串 → CString 的转换一律显式用 CString(CA2T(...)) 构造，
//       避免 VC++ ConformanceMode 下 CA2W → CString 的双重用户自定义转换被拒(C2440)。
/////////////////////////////////////////////////////////////////////////////
BOOL CPEParser::ParseFile(LPCTSTR lpszFilePath, PEResult& outResult)
{
    // 先清空上一次解析结果，避免残留
    outResult.Clear();
    outResult.strFilePath = lpszFilePath;

    // ---------- 阶段0：打开并读取整个文件到内存 ----------
    HANDLE hFile = CreateFile(lpszFilePath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE)
    {
        outResult.strErrorMsg.Format(_T("无法打开文件: %s"), lpszFilePath);
        return FALSE;
    }

    // 连最小的 IMAGE_DOS_HEADER (64 字节) 都达不到，直接判定非 PE
    DWORD dwFileSize = GetFileSize(hFile, NULL);
    if (dwFileSize < sizeof(IMAGE_DOS_HEADER))
    {
        outResult.strErrorMsg = _T("文件太小，不是有效的PE文件");
        CloseHandle(hFile);
        return FALSE;
    }

    BYTE* pFileData = new BYTE[dwFileSize];
    DWORD dwBytesRead = 0;
    if (!ReadFile(hFile, pFileData, dwFileSize, &dwBytesRead, NULL) || dwBytesRead != dwFileSize)
    {
        outResult.strErrorMsg = _T("读取文件失败");
        delete[] pFileData;
        CloseHandle(hFile);
        return FALSE;
    }
    CloseHandle(hFile);

    // ---------- 阶段1：校验并填充 DOS 头 ----------
    // DOS 头是为了兼容 16 位 DOS 时代的 stub，PE 只关心 e_magic='MZ' 与 e_lfanew(到 NT 头的偏移)
    PIMAGE_DOS_HEADER pDosHeader = (PIMAGE_DOS_HEADER)pFileData;
    if (pDosHeader->e_magic != IMAGE_DOS_SIGNATURE) // 'MZ'
    {
        outResult.strErrorMsg.Format(_T("无效的DOS签名: 0x%04X (期望: 0x%04X 'MZ')"), pDosHeader->e_magic, IMAGE_DOS_SIGNATURE);
        delete[] pFileData;
        return FALSE;
    }

    // 填充 DOS 头字段到输出
    {
        auto& v = outResult.vecDOSHeader;
        v.push_back({ _T("DOS头"), _T("e_magic (签名)"),      FormatHex(pDosHeader->e_magic, 4), _T("必须为 'MZ' (0x5A4D)") });
        CString strLastPage; strLastPage.Format(_T("%u"), pDosHeader->e_cblp);
        v.push_back({ _T("DOS头"), _T("e_cblp (最后页字节数)"), strLastPage, _T("最后一页使用的字节数") });
        CString strPages; strPages.Format(_T("%u"), pDosHeader->e_cp);
        v.push_back({ _T("DOS头"), _T("e_cp (文件页数)"),       strPages, _T("文件中512字节页数") });
        CString strRelocs; strRelocs.Format(_T("%u"), pDosHeader->e_crlc);
        v.push_back({ _T("DOS头"), _T("e_crlc (重定位项数)"),   strRelocs, _T("重定位项数目") });
        CString strHdrSize; strHdrSize.Format(_T("%u"), pDosHeader->e_cparhdr);
        v.push_back({ _T("DOS头"), _T("e_cparhdr (头大小)"),    strHdrSize, _T("头段落大小") });
        CString strMin; strMin.Format(_T("%u"), pDosHeader->e_minalloc);
        v.push_back({ _T("DOS头"), _T("e_minalloc (最小内存)"), strMin, _T("程序所需最小额外内存(段)") });
        CString strMax; strMax.Format(_T("%u"), pDosHeader->e_maxalloc);
        v.push_back({ _T("DOS头"), _T("e_maxalloc (最大内存)"), strMax, _T("程序所需最大额外内存(段)") });
        v.push_back({ _T("DOS头"), _T("e_ss (初始SS)"),         FormatHex(pDosHeader->e_ss, 4), _T("初始栈段寄存器值") });
        v.push_back({ _T("DOS头"), _T("e_sp (初始SP)"),         FormatHex(pDosHeader->e_sp, 4), _T("初始栈指针值") });
        v.push_back({ _T("DOS头"), _T("e_csum (校验和)"),       FormatHex(pDosHeader->e_csum, 4), _T("文件校验和") });
        v.push_back({ _T("DOS头"), _T("e_ip (初始IP)"),         FormatHex(pDosHeader->e_ip, 4), _T("初始指令指针") });
        v.push_back({ _T("DOS头"), _T("e_cs (初始CS)"),         FormatHex(pDosHeader->e_cs, 4), _T("初始代码段值") });
        v.push_back({ _T("DOS头"), _T("e_lfarlc (重定位表偏移)"), FormatHex(pDosHeader->e_lfarlc, 4), _T("重定位表文件偏移") });
        CString strOvno; strOvno.Format(_T("%u"), pDosHeader->e_ovno);
        v.push_back({ _T("DOS头"), _T("e_ovno (覆盖号)"),       strOvno, _T("覆盖号") });
        v.push_back({ _T("DOS头"), _T("e_lfanew (PE签名偏移)"), FormatHex(pDosHeader->e_lfanew, 8), _T("指向PE签名的文件偏移") });
    }

    // ---------- 阶段2：NT Headers 签名校验 ----------
    // e_lfanew 指向文件中的 4 字节 NT Signature："PE\0\0" = 0x00004550
    if (pDosHeader->e_lfanew + sizeof(IMAGE_NT_SIGNATURE) > dwFileSize)
    {
        outResult.strErrorMsg = _T("PE签名偏移越界");
        delete[] pFileData;
        return FALSE;
    }
    DWORD dwNTSignatureOffset = pDosHeader->e_lfanew;
    DWORD dwNTSig = *(DWORD*)(pFileData + dwNTSignatureOffset);
    if (dwNTSig != IMAGE_NT_SIGNATURE) // 'PE\0\0'
    {
        outResult.strErrorMsg.Format(_T("无效的PE签名: 0x%08X (期望: 0x%08X 'PE\\0\\0')"), dwNTSig, IMAGE_NT_SIGNATURE);
        delete[] pFileData;
        return FALSE;
    }

    // Signature 之后紧邻的是 IMAGE_FILE_HEADER (COFF 文件头，20字节固定)
    PIMAGE_FILE_HEADER pFileHeader = (PIMAGE_FILE_HEADER)(pFileData + dwNTSignatureOffset + sizeof(DWORD));
    PIMAGE_OPTIONAL_HEADER32 pOptHeader32 = NULL;
    PIMAGE_OPTIONAL_HEADER64 pOptHeader64 = NULL;
    BOOL bIs64Bit = FALSE;
    WORD wOptMagic = 0;

    // ---------- 阶段3：读取 Optional Header Magic，区分 PE32 / PE32+ ----------
    // 注意："Optional Header" 名字叫 optional 但在 PE EXE/DLL 中实际上是强制存在的
    // Magic = 0x10B → PE32 (x86)，sizeof=224；Magic = 0x20B → PE32+ (x64)，sizeof=240
    if ((BYTE*)(pFileHeader + 1) + 2 > pFileData + dwFileSize)
    {
        outResult.strErrorMsg = _T("OptionalHeader Magic越界");
        delete[] pFileData;
        return FALSE;
    }
    wOptMagic = *(WORD*)((BYTE*)(pFileHeader + 1));

    if (wOptMagic == IMAGE_NT_OPTIONAL_HDR64_MAGIC)
    {
        bIs64Bit = TRUE;
        pOptHeader64 = (PIMAGE_OPTIONAL_HEADER64)((BYTE*)(pFileHeader + 1));
        if ((BYTE*)pOptHeader64 + sizeof(IMAGE_OPTIONAL_HEADER64) > pFileData + dwFileSize)
        {
            outResult.strErrorMsg = _T("OptionalHeader64越界");
            delete[] pFileData;
            return FALSE;
        }
    }
    else if (wOptMagic == IMAGE_NT_OPTIONAL_HDR32_MAGIC)
    {
        bIs64Bit = FALSE;
        pOptHeader32 = (PIMAGE_OPTIONAL_HEADER32)((BYTE*)(pFileHeader + 1));
        if ((BYTE*)pOptHeader32 + sizeof(IMAGE_OPTIONAL_HEADER32) > pFileData + dwFileSize)
        {
            outResult.strErrorMsg = _T("OptionalHeader32越界");
            delete[] pFileData;
            return FALSE;
        }
    }
    else
    {
        outResult.strErrorMsg.Format(_T("无效的OptionalHeader Magic: 0x%04X"), wOptMagic);
        delete[] pFileData;
        return FALSE;
    }

    // ---------- 阶段4：填充 COFF File Header ----------
    {
        auto& v = outResult.vecFileHeader;
        v.push_back({ _T("文件头"), _T("Machine (机器类型)"),      MachineToString(pFileHeader->Machine), FormatHex(pFileHeader->Machine, 4) });
        CString strNumSec; strNumSec.Format(_T("%u"), pFileHeader->NumberOfSections);
        v.push_back({ _T("文件头"), _T("NumberOfSections (节数)"),  strNumSec, _T("节表中的节数目") });
        CString strTime; strTime.Format(_T("0x%08X (%u)"), pFileHeader->TimeDateStamp, pFileHeader->TimeDateStamp);
        v.push_back({ _T("文件头"), _T("TimeDateStamp (时间戳)"),   strTime, _T("文件创建时间戳") });
        v.push_back({ _T("文件头"), _T("PointerToSymbolTable"),    FormatHex(pFileHeader->PointerToSymbolTable, 8), _T("COFF符号表偏移，0表示无") });
        CString strSym; strSym.Format(_T("%u"), pFileHeader->NumberOfSymbols);
        v.push_back({ _T("文件头"), _T("NumberOfSymbols"),         strSym, _T("COFF符号数目") });
        CString strOptSz; strOptSz.Format(_T("%u"), pFileHeader->SizeOfOptionalHeader);
        v.push_back({ _T("文件头"), _T("SizeOfOptionalHeader"),    strOptSz, _T("可选头大小") });
        v.push_back({ _T("文件头"), _T("Characteristics (属性)"),  CharacteristicsToString(pFileHeader->Characteristics), FormatHex(pFileHeader->Characteristics, 4) });
    }

    // ---------- 阶段5：填充 Optional Header ----------
    // 因为 PE32 与 PE32+ 的字段布局/大小差异较大（比如 ImageBase 32位是 DWORD、64位是 ULONGLONG），
    // 这里分两个分支分别格式化字段。注意：PE32+ 去掉了 BaseOfData 字段。
    {
        auto& v = outResult.vecOptionalHeader;
        if (!bIs64Bit)
        {
            auto& oh = *pOptHeader32;
            v.push_back({ _T("可选头"), _T("Magic"),                     MagicToString(oh.Magic), FormatHex(oh.Magic, 4) });
            CString strLv; strLv.Format(_T("%u.%u"), oh.MajorLinkerVersion, oh.MinorLinkerVersion);
            v.push_back({ _T("可选头"), _T("LinkerVersion (链接器版本)"), strLv, _T("主要.次要版本") });
            CString strCode; strCode.Format(_T("0x%X (%u)"), oh.SizeOfCode, oh.SizeOfCode);
            v.push_back({ _T("可选头"), _T("SizeOfCode (代码大小)"),     strCode, _T("所有代码节总大小") });
            CString strInitD; strInitD.Format(_T("0x%X (%u)"), oh.SizeOfInitializedData, oh.SizeOfInitializedData);
            v.push_back({ _T("可选头"), _T("SizeOfInitializedData"),     strInitD, _T("已初始化数据大小") });
            CString strUnInitD; strUnInitD.Format(_T("0x%X (%u)"), oh.SizeOfUninitializedData, oh.SizeOfUninitializedData);
            v.push_back({ _T("可选头"), _T("SizeOfUninitializedData"),   strUnInitD, _T("未初始化数据(BSS)大小") });
            v.push_back({ _T("可选头"), _T("AddressOfEntryPoint (EP)"),  FormatHex(oh.AddressOfEntryPoint, 8), _T("入口点RVA") });
            v.push_back({ _T("可选头"), _T("BaseOfCode"),                FormatHex(oh.BaseOfCode, 8), _T("代码节起始RVA") });
            v.push_back({ _T("可选头"), _T("BaseOfData"),                FormatHex(oh.BaseOfData, 8), _T("数据节起始RVA (仅PE32)") });
            v.push_back({ _T("可选头"), _T("ImageBase (镜像基址)"),      FormatHex(oh.ImageBase, 8), _T("加载到内存中的首选基址") });
            CString strSecAlign; strSecAlign.Format(_T("0x%X (%u)"), oh.SectionAlignment, oh.SectionAlignment);
            v.push_back({ _T("可选头"), _T("SectionAlignment (节对齐)"), strSecAlign, _T("内存中节的对齐") });
            CString strFileAlign; strFileAlign.Format(_T("0x%X (%u)"), oh.FileAlignment, oh.FileAlignment);
            v.push_back({ _T("可选头"), _T("FileAlignment (文件对齐)"),  strFileAlign, _T("磁盘文件中节的对齐") });
            CString strOsV; strOsV.Format(_T("%u.%u"), oh.MajorOperatingSystemVersion, oh.MinorOperatingSystemVersion);
            v.push_back({ _T("可选头"), _T("OSVersion (操作系统版本)"), strOsV, _T("主要.次要版本") });
            CString strImgV; strImgV.Format(_T("%u.%u"), oh.MajorImageVersion, oh.MinorImageVersion);
            v.push_back({ _T("可选头"), _T("ImageVersion (映像版本)"),   strImgV, _T("主要.次要版本") });
            CString strSubV; strSubV.Format(_T("%u.%u"), oh.MajorSubsystemVersion, oh.MinorSubsystemVersion);
            v.push_back({ _T("可选头"), _T("SubsystemVersion"),          strSubV, _T("子系统版本") });
            v.push_back({ _T("可选头"), _T("Win32VersionValue"),         FormatHex(oh.Win32VersionValue, 8), _T("保留，通常为0") });
            CString strImgSz; strImgSz.Format(_T("0x%X (%u)"), oh.SizeOfImage, oh.SizeOfImage);
            v.push_back({ _T("可选头"), _T("SizeOfImage (镜像大小)"),    strImgSz, _T("加载后整个镜像大小(含头)") });
            CString strHdrSz; strHdrSz.Format(_T("0x%X (%u)"), oh.SizeOfHeaders, oh.SizeOfHeaders);
            v.push_back({ _T("可选头"), _T("SizeOfHeaders (头大小)"),    strHdrSz, _T("所有头+节表的大小") });
            v.push_back({ _T("可选头"), _T("CheckSum (校验和)"),         FormatHex(oh.CheckSum, 8), _T("映像校验和") });
            v.push_back({ _T("可选头"), _T("Subsystem (子系统)"),       SubsystemToString(oh.Subsystem), FormatHex(oh.Subsystem, 4) });
            v.push_back({ _T("可选头"), _T("DllCharacteristics"),        DllCharacteristicsToString(oh.DllCharacteristics), FormatHex(oh.DllCharacteristics, 4) });
            CString strStackR; strStackR.Format(_T("0x%X (%u)"), oh.SizeOfStackReserve, oh.SizeOfStackReserve);
            v.push_back({ _T("可选头"), _T("SizeOfStackReserve"),        strStackR, _T("栈保留大小") });
            CString strStackC; strStackC.Format(_T("0x%X (%u)"), oh.SizeOfStackCommit, oh.SizeOfStackCommit);
            v.push_back({ _T("可选头"), _T("SizeOfStackCommit"),         strStackC, _T("栈提交大小") });
            CString strHeapR; strHeapR.Format(_T("0x%X (%u)"), oh.SizeOfHeapReserve, oh.SizeOfHeapReserve);
            v.push_back({ _T("可选头"), _T("SizeOfHeapReserve"),         strHeapR, _T("堆保留大小") });
            CString strHeapC; strHeapC.Format(_T("0x%X (%u)"), oh.SizeOfHeapCommit, oh.SizeOfHeapCommit);
            v.push_back({ _T("可选头"), _T("SizeOfHeapCommit"),          strHeapC, _T("堆提交大小") });
            v.push_back({ _T("可选头"), _T("LoaderFlags"),               FormatHex(oh.LoaderFlags, 8), _T("加载器标志(已弃用)") });
            CString strNumDD; strNumDD.Format(_T("%u"), oh.NumberOfRvaAndSizes);
            v.push_back({ _T("可选头"), _T("NumberOfRvaAndSizes"),       strNumDD, _T("数据目录条目数，通常16") });
        }
        else
        {
            auto& oh = *pOptHeader64;
            v.push_back({ _T("可选头"), _T("Magic"),                     MagicToString(oh.Magic), FormatHex(oh.Magic, 4) });
            CString strLv; strLv.Format(_T("%u.%u"), oh.MajorLinkerVersion, oh.MinorLinkerVersion);
            v.push_back({ _T("可选头"), _T("LinkerVersion (链接器版本)"), strLv, _T("主要.次要版本") });
            CString strCode; strCode.Format(_T("0x%X (%u)"), oh.SizeOfCode, oh.SizeOfCode);
            v.push_back({ _T("可选头"), _T("SizeOfCode (代码大小)"),     strCode, _T("所有代码节总大小") });
            CString strInitD; strInitD.Format(_T("0x%X (%u)"), oh.SizeOfInitializedData, oh.SizeOfInitializedData);
            v.push_back({ _T("可选头"), _T("SizeOfInitializedData"),     strInitD, _T("已初始化数据大小") });
            CString strUnInitD; strUnInitD.Format(_T("0x%X (%u)"), oh.SizeOfUninitializedData, oh.SizeOfUninitializedData);
            v.push_back({ _T("可选头"), _T("SizeOfUninitializedData"),   strUnInitD, _T("未初始化数据(BSS)大小") });
            v.push_back({ _T("可选头"), _T("AddressOfEntryPoint (EP)"),  FormatHex(oh.AddressOfEntryPoint, 8), _T("入口点RVA") });
            v.push_back({ _T("可选头"), _T("BaseOfCode"),                FormatHex(oh.BaseOfCode, 8), _T("代码节起始RVA") });
            v.push_back({ _T("可选头"), _T("ImageBase (镜像基址)"),      FormatHex64(oh.ImageBase, 16), _T("加载到内存中的首选基址") });
            CString strSecAlign; strSecAlign.Format(_T("0x%X (%u)"), oh.SectionAlignment, oh.SectionAlignment);
            v.push_back({ _T("可选头"), _T("SectionAlignment (节对齐)"), strSecAlign, _T("内存中节的对齐") });
            CString strFileAlign; strFileAlign.Format(_T("0x%X (%u)"), oh.FileAlignment, oh.FileAlignment);
            v.push_back({ _T("可选头"), _T("FileAlignment (文件对齐)"),  strFileAlign, _T("磁盘文件中节的对齐") });
            CString strOsV; strOsV.Format(_T("%u.%u"), oh.MajorOperatingSystemVersion, oh.MinorOperatingSystemVersion);
            v.push_back({ _T("可选头"), _T("OSVersion (操作系统版本)"), strOsV, _T("主要.次要版本") });
            CString strImgV; strImgV.Format(_T("%u.%u"), oh.MajorImageVersion, oh.MinorImageVersion);
            v.push_back({ _T("可选头"), _T("ImageVersion (映像版本)"),   strImgV, _T("主要.次要版本") });
            CString strSubV; strSubV.Format(_T("%u.%u"), oh.MajorSubsystemVersion, oh.MinorSubsystemVersion);
            v.push_back({ _T("可选头"), _T("SubsystemVersion"),          strSubV, _T("子系统版本") });
            v.push_back({ _T("可选头"), _T("Win32VersionValue"),         FormatHex(oh.Win32VersionValue, 8), _T("保留，通常为0") });
            CString strImgSz; strImgSz.Format(_T("0x%X (%u)"), oh.SizeOfImage, oh.SizeOfImage);
            v.push_back({ _T("可选头"), _T("SizeOfImage (镜像大小)"),    strImgSz, _T("加载后整个镜像大小(含头)") });
            CString strHdrSz; strHdrSz.Format(_T("0x%X (%u)"), oh.SizeOfHeaders, oh.SizeOfHeaders);
            v.push_back({ _T("可选头"), _T("SizeOfHeaders (头大小)"),    strHdrSz, _T("所有头+节表的大小") });
            v.push_back({ _T("可选头"), _T("CheckSum (校验和)"),         FormatHex(oh.CheckSum, 8), _T("映像校验和") });
            v.push_back({ _T("可选头"), _T("Subsystem (子系统)"),       SubsystemToString(oh.Subsystem), FormatHex(oh.Subsystem, 4) });
            v.push_back({ _T("可选头"), _T("DllCharacteristics"),        DllCharacteristicsToString(oh.DllCharacteristics), FormatHex(oh.DllCharacteristics, 4) });
            CString strStackR; strStackR.Format(_T("0x%I64X (%I64u)"), (ULONGLONG)oh.SizeOfStackReserve, (ULONGLONG)oh.SizeOfStackReserve);
            v.push_back({ _T("可选头"), _T("SizeOfStackReserve"),        strStackR, _T("栈保留大小") });
            CString strStackC; strStackC.Format(_T("0x%I64X (%I64u)"), (ULONGLONG)oh.SizeOfStackCommit, (ULONGLONG)oh.SizeOfStackCommit);
            v.push_back({ _T("可选头"), _T("SizeOfStackCommit"),         strStackC, _T("栈提交大小") });
            CString strHeapR; strHeapR.Format(_T("0x%I64X (%I64u)"), (ULONGLONG)oh.SizeOfHeapReserve, (ULONGLONG)oh.SizeOfHeapReserve);
            v.push_back({ _T("可选头"), _T("SizeOfHeapReserve"),         strHeapR, _T("堆保留大小") });
            CString strHeapC; strHeapC.Format(_T("0x%I64X (%I64u)"), (ULONGLONG)oh.SizeOfHeapCommit, (ULONGLONG)oh.SizeOfHeapCommit);
            v.push_back({ _T("可选头"), _T("SizeOfHeapCommit"),          strHeapC, _T("堆提交大小") });
            v.push_back({ _T("可选头"), _T("LoaderFlags"),               FormatHex(oh.LoaderFlags, 8), _T("加载器标志(已弃用)") });
            CString strNumDD; strNumDD.Format(_T("%u"), oh.NumberOfRvaAndSizes);
            v.push_back({ _T("可选头"), _T("NumberOfRvaAndSizes"),       strNumDD, _T("数据目录条目数，通常16") });
        }
    }

    // ---------- 阶段6：读取节表 (Section Table) ----------
    // 节表位置 = Optional Header 起始 + SizeOfOptionalHeader（必须用 SizeOfOptionalHeader
    // 而不是 sizeof(IMAGE_OPTIONAL_HEADERxx)，因为编译器可能在后面追加额外数据）
    PIMAGE_SECTION_HEADER pSections = NULL;
    if (!bIs64Bit)
        pSections = (PIMAGE_SECTION_HEADER)((BYTE*)pOptHeader32 + pFileHeader->SizeOfOptionalHeader);
    else
        pSections = (PIMAGE_SECTION_HEADER)((BYTE*)pOptHeader64 + pFileHeader->SizeOfOptionalHeader);

    if ((BYTE*)pSections + sizeof(IMAGE_SECTION_HEADER) * pFileHeader->NumberOfSections > pFileData + dwFileSize)
    {
        outResult.strErrorMsg = _T("节表越界");
        delete[] pFileData;
        return FALSE;
    }

    // 填充每一个节：Name 是 8 字节非 null 终结的 ASCII，手动补零后再转 TCHAR
    {
        WORD wNumSec = pFileHeader->NumberOfSections;
        for (WORD i = 0; i < wNumSec; i++)
        {
            PESectionInfo si;
            char szName[9] = { 0 };
            memcpy(szName, pSections[i].Name, 8);
            si.strName = CString(CA2T(szName));
            si.dwVirtualSize      = pSections[i].Misc.VirtualSize;
            si.dwVirtualAddress   = pSections[i].VirtualAddress;
            si.dwSizeOfRawData    = pSections[i].SizeOfRawData;
            si.dwPointerToRawData = pSections[i].PointerToRawData;
            si.dwCharacteristics  = pSections[i].Characteristics;
            si.strCharacteristics = SectionCharacteristicsToString(pSections[i].Characteristics);
            outResult.vecSections.push_back(si);
        }
    }

    // ---------- 阶段7：16 个数据目录 ----------
    // DataDirectory[0..NumberOfRvaAndSizes-1]，NumberOfRvaAndSizes 最多 16
    PIMAGE_DATA_DIRECTORY pDataDir = NULL;
    DWORD dwNumDataDir = 0;
    if (!bIs64Bit)
    {
        pDataDir = pOptHeader32->DataDirectory;
        dwNumDataDir = pOptHeader32->NumberOfRvaAndSizes;
    }
    else
    {
        pDataDir = pOptHeader64->DataDirectory;
        dwNumDataDir = pOptHeader64->NumberOfRvaAndSizes;
    }
    if (dwNumDataDir > 16) dwNumDataDir = 16;
    {
        for (DWORD i = 0; i < dwNumDataDir; i++)
        {
            PEDataDirectoryInfo di;
            di.strName           = DataDirectoryIndexToString((int)i);
            di.dwVirtualAddress  = pDataDir[i].VirtualAddress;
            di.dwSize            = pDataDir[i].Size;
            di.strDescription    = (pDataDir[i].VirtualAddress != 0) ? _T("存在") : _T("未使用");
            outResult.vecDataDirectories.push_back(di);
        }
    }

    // ---------- 阶段8：解析导入表 (Import Table / IDT) ----------
    // 数据结构：
    //   IMAGE_IMPORT_DESCRIPTOR[] — 每个 DLL 一条，Name 指向 DLL 名字符串
    //   OriginalFirstThunk → INT (Import Name Table, 指向 IMAGE_THUNK_DATAxx 数组)
    //   FirstThunk        → IAT (Import Address Table, 加载器覆盖为真实函数地址)
    // 解析 INT 时优先用 OriginalFirstThunk；若不存在（某些老编译器）则退回 FirstThunk。
    // 按序号导入判断：最高位为 1 (IMAGE_SNAP_BY_ORDINALxx)，低 16 位是序号值；
    // 否则 u1.AddressOfData 指向 IMAGE_IMPORT_BY_NAME (Hint + Name)。
    // PE32 用 IMAGE_THUNK_DATA32 (4字节)，PE64 用 IMAGE_THUNK_DATA64 (8字节)。
    {
        DWORD dwImpRVA  = pDataDir[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
        DWORD dwImpSize = pDataDir[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;
        if (dwImpRVA != 0 && dwImpSize > 0)
        {
            DWORD dwImpFOA = RVAtoFOA(dwImpRVA, pSections, pFileHeader->NumberOfSections, dwFileSize);
            if (dwImpFOA != 0)
            {
                PIMAGE_IMPORT_DESCRIPTOR pImpDesc = (PIMAGE_IMPORT_DESCRIPTOR)(pFileData + dwImpFOA);
                while (pImpDesc && pImpDesc->Name != 0)
                {
                    PEImportInfo importInfo;
                    DWORD dwNameFOA = RVAtoFOA(pImpDesc->Name, pSections, pFileHeader->NumberOfSections, dwFileSize);
                    if (dwNameFOA != 0 && dwNameFOA < dwFileSize)
                    {
                        importInfo.strDllName = CString(CA2T((char*)(pFileData + dwNameFOA)));
                    }

                    // 枚举函数 INT (OriginalFirstThunk)
                    DWORD dwThunkRVA = (pImpDesc->OriginalFirstThunk != 0) ? pImpDesc->OriginalFirstThunk : pImpDesc->FirstThunk;
                    if (dwThunkRVA != 0)
                    {
                        DWORD dwThunkFOA = RVAtoFOA(dwThunkRVA, pSections, pFileHeader->NumberOfSections, dwFileSize);
                        if (dwThunkFOA != 0)
                        {
                            if (!bIs64Bit)
                            {
                                PIMAGE_THUNK_DATA32 pThunk32 = (PIMAGE_THUNK_DATA32)(pFileData + dwThunkFOA);
                                while (pThunk32 && pThunk32->u1.AddressOfData != 0)
                                {
                                    if (IMAGE_SNAP_BY_ORDINAL32(pThunk32->u1.Ordinal))
                                    {
                                        DWORD dwOrd = (DWORD)IMAGE_ORDINAL32(pThunk32->u1.Ordinal);
                                        CString strName; strName.Format(_T("(按序号导入 #%u)"), dwOrd);
                                        importInfo.vecFunctions.push_back({ dwOrd, strName });
                                    }
                                    else
                                    {
                                        DWORD dwNameRVA = (DWORD)pThunk32->u1.AddressOfData;
                                        DWORD dwFnFOA = RVAtoFOA(dwNameRVA, pSections, pFileHeader->NumberOfSections, dwFileSize);
                                        if (dwFnFOA != 0 && dwFnFOA + 2 < dwFileSize)
                                        {
                                            PIMAGE_IMPORT_BY_NAME pImpName = (PIMAGE_IMPORT_BY_NAME)(pFileData + dwFnFOA);
                                            WORD wHint = pImpName->Hint;
                                            CString strName = CString(CA2T(pImpName->Name));
                                            importInfo.vecFunctions.push_back({ (DWORD)wHint, strName });
                                        }
                                    }
                                    pThunk32++;
                                    if ((BYTE*)pThunk32 > pFileData + dwFileSize) break;
                                }
                            }
                            else
                            {
                                PIMAGE_THUNK_DATA64 pThunk64 = (PIMAGE_THUNK_DATA64)(pFileData + dwThunkFOA);
                                while (pThunk64 && pThunk64->u1.AddressOfData != 0)
                                {
                                    if (IMAGE_SNAP_BY_ORDINAL64(pThunk64->u1.Ordinal))
                                    {
                                        DWORD dwOrd = (DWORD)IMAGE_ORDINAL64(pThunk64->u1.Ordinal);
                                        CString strName; strName.Format(_T("(按序号导入 #%u)"), dwOrd);
                                        importInfo.vecFunctions.push_back({ dwOrd, strName });
                                    }
                                    else
                                    {
                                        DWORD dwNameRVA = (DWORD)pThunk64->u1.AddressOfData;
                                        DWORD dwFnFOA = RVAtoFOA(dwNameRVA, pSections, pFileHeader->NumberOfSections, dwFileSize);
                                        if (dwFnFOA != 0 && dwFnFOA + 2 < dwFileSize)
                                        {
                                            PIMAGE_IMPORT_BY_NAME pImpName = (PIMAGE_IMPORT_BY_NAME)(pFileData + dwFnFOA);
                                            WORD wHint = pImpName->Hint;
                                            CString strName = CString(CA2T(pImpName->Name));
                                            importInfo.vecFunctions.push_back({ (DWORD)wHint, strName });
                                        }
                                    }
                                    pThunk64++;
                                    if ((BYTE*)pThunk64 > pFileData + dwFileSize) break;
                                }
                            }
                        }
                    }

                    outResult.vecImports.push_back(importInfo);
                    pImpDesc++;
                    if ((BYTE*)pImpDesc > pFileData + dwFileSize) break;
                }
            }
        }
    }

    // ---------- 阶段9：解析导出表 (Export Directory / EDT) ----------
    // 核心：
    //   * AddressOfFunctions  (EAT 数组，长度 = NumberOfFunctions)
    //   * AddressOfNames      (名字指针数组，长度 = NumberOfNames)
    //   * AddressOfNameOrdinals (每个名字对应 EAT 的 index，长度 = NumberOfNames)
    // 真实导出序号 = Base + AddressOfNameOrdinals[i]
    // 仅 NumberOfNames 个条目有函数名；NumberOfFunctions - NumberOfNames 个是"仅序号导出"，
    // 没有对应的名字（本解析器暂不列举这些纯序号条目，仅把命名导出列出）
    {
        DWORD dwExpRVA  = pDataDir[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
        DWORD dwExpSize = pDataDir[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
        if (dwExpRVA != 0 && dwExpSize > 0)
        {
            DWORD dwExpFOA = RVAtoFOA(dwExpRVA, pSections, pFileHeader->NumberOfSections, dwFileSize);
            if (dwExpFOA != 0 && dwExpFOA + sizeof(IMAGE_EXPORT_DIRECTORY) <= dwFileSize)
            {
                PIMAGE_EXPORT_DIRECTORY pExpDir = (PIMAGE_EXPORT_DIRECTORY)(pFileData + dwExpFOA);
                outResult.exportInfo.strDllName.Empty();
                DWORD dwNameFOA = RVAtoFOA(pExpDir->Name, pSections, pFileHeader->NumberOfSections, dwFileSize);
                if (dwNameFOA != 0)
                    outResult.exportInfo.strDllName = CString(CA2T((char*)(pFileData + dwNameFOA)));
                outResult.exportInfo.dwBase               = pExpDir->Base;
                outResult.exportInfo.dwNumberOfFunctions  = pExpDir->NumberOfFunctions;
                outResult.exportInfo.dwNumberOfNames      = pExpDir->NumberOfNames;

                DWORD dwAddrFuncFOA   = RVAtoFOA(pExpDir->AddressOfFunctions,     pSections, pFileHeader->NumberOfSections, dwFileSize);
                DWORD dwAddrNamesFOA  = RVAtoFOA(pExpDir->AddressOfNames,         pSections, pFileHeader->NumberOfSections, dwFileSize);
                DWORD dwAddrOrdFOA    = RVAtoFOA(pExpDir->AddressOfNameOrdinals,  pSections, pFileHeader->NumberOfSections, dwFileSize);

                if (dwAddrNamesFOA != 0 && dwAddrOrdFOA != 0 && dwAddrFuncFOA != 0)
                {
                    PDWORD  pdwFuncRVA   = (PDWORD)(pFileData + dwAddrFuncFOA);
                    PDWORD  pdwNameRVA   = (PDWORD)(pFileData + dwAddrNamesFOA);
                    PWORD   pwOrdinals   = (PWORD)(pFileData + dwAddrOrdFOA);

                    for (DWORD i = 0; i < pExpDir->NumberOfNames; i++)
                    {
                        WORD  wOrdinalIndex = pwOrdinals[i];
                        DWORD dwOrdinal     = wOrdinalIndex + pExpDir->Base;
                        DWORD dwNameRVA     = pdwNameRVA[i];
                        CString strName;
                        DWORD dwFnNameFOA = RVAtoFOA(dwNameRVA, pSections, pFileHeader->NumberOfSections, dwFileSize);
                        if (dwFnNameFOA != 0)
                            strName = CString(CA2T((char*)(pFileData + dwFnNameFOA)));
                        else
                        {
                            strName.Format(_T("N/A (RVA: %X)"), dwNameRVA);
                        }
                        outResult.exportInfo.vecExports.push_back(std::make_tuple(dwOrdinal, (WORD)i, strName));
                    }
                }
            }
        }
    }

    outResult.bValidPE = TRUE;
    delete[] pFileData;
    return TRUE;
}
