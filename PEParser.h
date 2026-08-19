#pragma once

/////////////////////////////////////////////////////////////////////////////
// PEParser.h — PE (Portable Executable) 文件格式解析器 — 数据结构与接口
// 支持格式：PE32 (x86) 与 PE32+ (x64)
// 解析内容：DOS头、COFF文件头、Optional头、节表、数据目录、导入表、导出表
/////////////////////////////////////////////////////////////////////////////

/////////////////////////////////////////////////////////////////////////////
// 单个通用字段信息（通用4列表格展示：分类 / 字段名 / 值 / 说明）
/////////////////////////////////////////////////////////////////////////////
struct PEFieldInfo
{
    CString strCategory;    // 字段所属大类别（如 "DOS头" / "文件头" / "可选头"）
    CString strFieldName;   // 字段名称，一般保留英文原名以便查阅
    CString strValue;       // 字段值字符串化（十六进制/十进制/中文说明）
    CString strDescription; // 字段含义的中文简要说明
};

/////////////////////////////////////////////////////////////////////////////
// 节表（Section Table / 区块表）单条信息
/////////////////////////////////////////////////////////////////////////////
struct PESectionInfo
{
    CString strName;              // 节名称（8字节ASCII，常见：.text/.rdata/.data/.rsrc/.reloc/.pdata等）
    DWORD   dwVirtualSize;        // 加载到内存后的节大小（未对齐）
    DWORD   dwVirtualAddress;     // 相对虚拟地址 RVA（相对 ImageBase）
    DWORD   dwSizeOfRawData;      // 在磁盘文件上占用的大小（对齐后）
    DWORD   dwPointerToRawData;   // 在磁盘文件上的文件偏移 FOA
    DWORD   dwCharacteristics;    // 节属性原始位标志（读/写/执行/代码/数据/可丢弃等）
    CString strCharacteristics;   // 解析后以 ", " 分隔的属性名（人类可读）
};

/////////////////////////////////////////////////////////////////////////////
// 导入表（Import Table）单个 DLL 的导入信息
/////////////////////////////////////////////////////////////////////////////
struct PEImportInfo
{
    CString strDllName;    // 依赖的 DLL 名称（如 "kernel32.dll"）
    // vector -> pair(first=Hint/Ordinal序号, second=函数名或 "(按序号导入 #N)"）
    std::vector<std::pair<DWORD, CString>> vecFunctions;
};

/////////////////////////////////////////////////////////////////////////////
// 导出表（Export Table）信息
/////////////////////////////////////////////////////////////////////////////
struct PEExportInfo
{
    CString strDllName;     // 模块自身的原始 DLL 名称（与文件名可能不同）
    DWORD   dwBase;         // 导出序号的基数（实际序号 = index + Base）
    DWORD   dwNumberOfFunctions;   // EAT (Export Address Table) 条目总数（含仅序号导出）
    DWORD   dwNumberOfNames;       // 有名称的导出函数数量（<= numberOfFunctions）
    // tuple -> (0=Ordinal实际序号, 1=Hint/名字表索引, 2=函数名)
    std::vector<std::tuple<DWORD, WORD, CString>> vecExports;
};

/////////////////////////////////////////////////////////////////////////////
// 数据目录（Data Directory）单项 — 共 16 个标准槽位
/////////////////////////////////////////////////////////////////////////////
struct PEDataDirectoryInfo
{
    CString strName;            // 中文+英文的目录名称
    DWORD   dwVirtualAddress;   // 该目录的 RVA（0 = 未使用）
    DWORD   dwSize;             // 该目录的字节大小
    CString strDescription;     // "存在" 或 "未使用"
};

/////////////////////////////////////////////////////////////////////////////
// 完整的 PE 解析结果 — 由 CPEParser::ParseFile() 产出
// 设计要点：
//   * 所有字符串字段使用 MFC CString（Unicode/TCHAR 友好）
//   * 集合字段使用 std::vector 保持顺序
//   * Clear() 必须逐字段 reset，严禁对 CString / vector 用 memset
/////////////////////////////////////////////////////////////////////////////
class PEResult
{
public:
    CString strFilePath;            // 被解析文件的完整路径
    BOOL    bValidPE;               // 是否为合法的 PE（TRUE=解析成功，可查看下面7类数据）
    CString strErrorMsg;            // 若 bValidPE=FALSE，存放错误原因

    // 7 大分类解析结果，对应 UI 的 7 个 Tab
    std::vector<PEFieldInfo> vecDOSHeader;         // DOS 头（16项）
    std::vector<PEFieldInfo> vecFileHeader;        // COFF 文件头（7项）
    std::vector<PEFieldInfo> vecOptionalHeader;    // 可选头（PE32≈26项 / PE32+≈24项）
    std::vector<PESectionInfo> vecSections;        // 节表（NumberOfSections项）
    std::vector<PEDataDirectoryInfo> vecDataDirectories; // 16个数据目录
    std::vector<PEImportInfo> vecImports;          // 导入表（按 DLL 分组）
    PEExportInfo exportInfo;                       // 导出表（单一模块）

    // 显式清空所有字段（避免用 memset 破坏 CString / vector 的内部指针）
    void Clear()
    {
        strFilePath.Empty();
        bValidPE = FALSE;
        strErrorMsg.Empty();
        vecDOSHeader.clear();
        vecFileHeader.clear();
        vecOptionalHeader.clear();
        vecSections.clear();
        vecDataDirectories.clear();
        vecImports.clear();
        exportInfo.strDllName.Empty();
        exportInfo.dwBase = 0;
        exportInfo.dwNumberOfFunctions = 0;
        exportInfo.dwNumberOfNames = 0;
        exportInfo.vecExports.clear();
    }
};

/////////////////////////////////////////////////////////////////////////////
// PE 文件解析器核心类
// 用法：
//   CPEParser parser;
//   PEResult  result;
//   if (parser.ParseFile(_T("C:\\test.exe"), result)) {
//       // 读取 result.vecSections 等字段
//   }
/////////////////////////////////////////////////////////////////////////////
class CPEParser
{
public:
    CPEParser();
    ~CPEParser();

    // 唯一的公开入口：解析指定文件路径，结果写入 outResult
    // 返回 TRUE = 成功；FALSE = 失败（outResult.strErrorMsg 有原因）
    BOOL ParseFile(LPCTSTR lpszFilePath, PEResult& outResult);

private:
    // -------------------- 辅助转换/格式化函数 --------------------

    // RVA (Relative Virtual Address) → FOA (File Offset Address)
    // 算法：遍历节表，找到 RVA 所在的 [VirtualAddress, VirtualAddress+VirtualSize) 区间
    //       然后按节内偏移 = RVA - VirtualAddress，加上 PointerToRawData 得 FOA
    // 若找不到对应节且 RVA < 文件大小，则直接当作 FOA 回退（某些加壳/手工对齐情况）
    // 所有越界访问都返回 0 视为无效，由上层判断
    DWORD RVAtoFOA(DWORD dwRVA, PIMAGE_SECTION_HEADER pSections, WORD wNumberOfSections, DWORD dwFileSize);

    // 32位 / 64位 数值 → "0xNNNN" 形式的CString（前导零对齐）
    CString FormatHex(DWORD dwValue, int nWidth = 8);
    CString FormatHex64(ULONGLONG ullValue, int nWidth = 16);

    // COFF File Header Characteristics 位标志 → 中文/英文 "FLAG1 | FLAG2"
    CString CharacteristicsToString(DWORD dwChars);

    // Optional Header DllCharacteristics 位标志（安全相关：ASLR / DEP / CFG 等）
    CString DllCharacteristicsToString(WORD wChars);

    // Subsystem → 人类可读描述（GUI / CUI / Native / EFI …）
    CString SubsystemToString(WORD wSubsystem);

    // Machine (CPU 架构) → "x86 / x64 / ARM64 …"
    CString MachineToString(WORD wMachine);

    // OptionalHeader Magic → "PE32 (32位) / PE32+ (64位) / ROM"
    CString MagicToString(WORD wMagic);

    // 数据目录索引 0~15 → 中英文名
    CString DataDirectoryIndexToString(int nIndex);

    // 节 Characteristics 位标志 → 人类可读属性（CODE / READ / EXECUTE / WRITE …）
    CString SectionCharacteristicsToString(DWORD dwChars);
};
