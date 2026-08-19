#include "stdafx.h"
#include "PELoader.h"
#include "PELoaderDoc.h"
#include "PELoaderView.h"
#include "Resource.h"

#ifdef _DEBUG
#define new DEBUG_NEW
#endif

/////////////////////////////////////////////////////////////////////////////
// CPELoaderView — 表单视图实现
// 本文件承担所有 UI 交互逻辑：
//   * 初始化：DoDataExchange() 把控件 ID 绑定到成员变量；
//             OnInitialUpdate() 启用拖拽、插入 7 个 Tab 文本、设置 List 样式。
//   * 用户触发 PE 解析的两条路径：
//       ① OnBnClickedBtnOpen() — 点击 [打开文件] → CFileDialog → Doc.LoadPEFile
//       ② OnDropFiles()        — 系统 WM_DROPFILES → 取第一个文件 → Doc.LoadPEFile
//   * 数据刷新：
//       UpdatePEData() 根据 m_nCurrentTab 分发给 7 个 Fill*() 方法；
//       每个 Fill*() 先调用 SetListStyleGrid + InsertListColumn 建立列头，
//       再 InsertItem + SetItemText 逐行填充（类 Excel 观感）。
//   * 自适应布局：
//       OnSize() 触发 ResizeControl()，按当前客户区尺寸手动 MoveWindow 每个控件。
//       CTabCtrl 需要 AdjustRect + ClientToScreen 才能让 ListCtrl 正确嵌在 Tab 内部。
/////////////////////////////////////////////////////////////////////////////

IMPLEMENT_DYNCREATE(CPELoaderView, CFormView)

BEGIN_MESSAGE_MAP(CPELoaderView, CFormView)
    ON_WM_DROPFILES()               // 拖拽消息
    ON_WM_SIZE()                    // 窗口大小变化
    ON_BN_CLICKED(IDC_BTN_OPEN, &CPELoaderView::OnBnClickedBtnOpen)
    ON_NOTIFY(TCN_SELCHANGE, IDC_TAB_INFO, &CPELoaderView::OnSelchangeTabInfo)
END_MESSAGE_MAP()

// 构造：SDI 框架会动态创建 CPELoaderView（IMPLEMENT_DYNCREATE）
CPELoaderView::CPELoaderView() noexcept
    : CFormView(IDD_PELOADER_FORM)
    , m_nCurrentTab(0)  // 默认显示 DOS 头 Tab
{
    // TODO: 在此处添加构造代码
}

CPELoaderView::~CPELoaderView()
{
}

// DDX：把控件 ID 与成员变量关联，框架会自动 SubclassWindow
void CPELoaderView::DoDataExchange(CDataExchange* pDX)
{
    CFormView::DoDataExchange(pDX);
    DDX_Control(pDX, IDC_TAB_INFO, m_tabCtrl);
    DDX_Control(pDX, IDC_LIST_GRID, m_listGrid);
    DDX_Control(pDX, IDC_BTN_OPEN, m_btnOpen);
    DDX_Control(pDX, IDC_STATIC_FILEPATH, m_stcFilePath);
    DDX_Control(pDX, IDC_EDIT_FILEPATH, m_editFilePath);
    DDX_Control(pDX, IDC_STATIC_DROPHINT, m_stcDropHint);
}

BOOL CPELoaderView::PreCreateWindow(CREATESTRUCT& cs)
{
    // TODO: 在此处通过修改 CREATESTRUCT cs 来修改窗口类或样式
    return CFormView::PreCreateWindow(cs);
}

/////////////////////////////////////////////////////////////////////////////
// OnInitialUpdate — 视图首次创建并与 Doc 绑定后调用（只执行一次）
// 三步初始化：开启接受拖拽文件、初始化 Tab+List 控件、做一次自适应布局。
/////////////////////////////////////////////////////////////////////////////
void CPELoaderView::OnInitialUpdate()
{
    CFormView::OnInitialUpdate();

    // 让这个 FormView 响应 WM_DROPFILES（文件管理器拖入本窗口即解析）
    DragAcceptFiles(TRUE);

    // 控件初始化顺序：先 Tab 后 List，List 的位置依赖 Tab 尺寸
    InitTabControl();
    InitListControl();
    ResizeControl();
    // 首次刷新（此时文档为空，会显示"尚未加载有效的PE文件"提示）
    UpdatePEData();
}

/////////////////////////////////////////////////////////////////////////////
// InitTabControl — 插入 7 个 Tab 页，索引顺序必须与 Resource.h 的常量一致
/////////////////////////////////////////////////////////////////////////////
void CPELoaderView::InitTabControl()
{
    if (m_tabCtrl.GetSafeHwnd() == NULL) return;

    m_tabCtrl.DeleteAllItems();
    m_tabCtrl.InsertItem(TAB_DOS_HEADER,       _T("DOS头"));
    m_tabCtrl.InsertItem(TAB_FILE_HEADER,      _T("文件头 (File Header)"));
    m_tabCtrl.InsertItem(TAB_OPTIONAL_HEADER,  _T("可选头 (Optional Header)"));
    m_tabCtrl.InsertItem(TAB_SECTIONS,         _T("节表 (Sections)"));
    m_tabCtrl.InsertItem(TAB_DATA_DIRECTORIES, _T("数据目录 (Data Directories)"));
    m_tabCtrl.InsertItem(TAB_IMPORTS,          _T("导入表 (Imports)"));
    m_tabCtrl.InsertItem(TAB_EXPORTS,          _T("导出表 (Exports)"));
    // 默认回到 DOS 头
    m_tabCtrl.SetCurSel(TAB_DOS_HEADER);
    m_nCurrentTab = TAB_DOS_HEADER;
}

void CPELoaderView::InitListControl()
{
    if (m_listGrid.GetSafeHwnd() == NULL) return;
    // 设置扩展样式（网格/整行选择/双缓冲等）
    SetListStyleGrid();
}

/////////////////////////////////////////////////////////////////////////////
// SetListStyleGrid — 统一启用 ListCtrl 的"类 Excel"观感
//   LVS_EX_GRIDLINES       = 单元格网格线
//   LVS_EX_FULLROWSELECT   = 选中整行而不是单个子项
//   LVS_EX_HEADERDRAGDROP  = 可拖动列头交换顺序
//   LVS_EX_DOUBLEBUFFER    = 防闪烁（XP+）
//   LVS_EX_LABELTIP        = 文字被截断时弹 tooltip
//   LVS_EX_FLATSB          = 扁平滚动条
/////////////////////////////////////////////////////////////////////////////
void CPELoaderView::SetListStyleGrid()
{
    DWORD dwStyle = m_listGrid.GetExtendedStyle();
    dwStyle |= LVS_EX_GRIDLINES;
    dwStyle |= LVS_EX_FULLROWSELECT;
    dwStyle |= LVS_EX_HEADERDRAGDROP;
    dwStyle |= LVS_EX_DOUBLEBUFFER;
    dwStyle |= LVS_EX_LABELTIP;
    dwStyle |= LVS_EX_FLATSB;
    m_listGrid.SetExtendedStyle(dwStyle);
}

// 简化插入 Report 样式列头（默认左对齐）
void CPELoaderView::InsertListColumn(int nCol, LPCTSTR lpszText, int nWidth)
{
    m_listGrid.InsertColumn(nCol, lpszText, LVCFMT_LEFT, nWidth);
}

/////////////////////////////////////////////////////////////////////////////
// ResizeControl — 纯手写动态布局（因 MFC CFormView 不提供现代 WinForms/WPF 的
// Anchor/Dock 布局系统；本工具直接按像素 MoveWindow 各控件，逻辑清晰可预测）
//
// 布局结构（从上到下）：
//   TopMargin(10) → 高度 28：
//     [Label "文件路径:" 80px][Edit 自适应宽度][Btn "打开文件" 100px]
//   +5 → Hint 静态文本 20px
//   +25 → Tab Control 填满余下客户区（底部留 Margin=10）
//   Tab Client → ListCtrl 嵌在 Tab 内部（AdjustRect + ScreenToClient 对齐）
/////////////////////////////////////////////////////////////////////////////
void CPELoaderView::ResizeControl()
{
    if (GetSafeHwnd() == NULL) return;

    CRect rcClient;
    GetClientRect(&rcClient);

    // --- 顶部：路径行 ---
    int nTopY = 10;
    int nMargin = 10;
    int nCtrlH = 28;
    int nBtnW  = 100;
    int nStcW  = 80;
    int nEditX = nMargin + nStcW + 5;
    // 编辑框自适应：总宽 - 两侧边距 - Label - 2处5px间隔 - 按钮
    int nEditW = rcClient.Width() - nMargin*2 - nStcW - 5 - nBtnW - 5;
    int nBtnX  = nEditX + nEditW + 5;

    if (m_stcFilePath.GetSafeHwnd())
        m_stcFilePath.MoveWindow(nMargin, nTopY, nStcW, nCtrlH);
    if (m_editFilePath.GetSafeHwnd())
        m_editFilePath.MoveWindow(nEditX, nTopY, nEditW, nCtrlH);
    if (m_btnOpen.GetSafeHwnd())
        m_btnOpen.MoveWindow(nBtnX, nTopY, nBtnW, nCtrlH);

    // --- 拖拽提示行 ---
    int nHintY = nTopY + nCtrlH + 5;
    if (m_stcDropHint.GetSafeHwnd())
        m_stcDropHint.MoveWindow(nMargin, nHintY, rcClient.Width() - nMargin*2, 20);

    // --- Tab 控件（占据余下区域，底部留 10px 边距）---
    int nTabY = nHintY + 25;
    int nTabH = rcClient.Height() - nTabY - nMargin;
    if (m_tabCtrl.GetSafeHwnd())
    {
        m_tabCtrl.MoveWindow(nMargin, nTabY, rcClient.Width() - nMargin*2, nTabH);
    }

    // --- ListCtrl：必须嵌在 Tab 内部（扣掉 Tab 头部的矩形）---
    if (m_listGrid.GetSafeHwnd() && m_tabCtrl.GetSafeHwnd())
    {
        CRect rcTab;
        m_tabCtrl.GetClientRect(&rcTab);
        // AdjustRect(FALSE, &rcTab)：把 Tab 的客户区扣除按钮条后得到真实可用矩形
        m_tabCtrl.AdjustRect(FALSE, &rcTab);
        // 再把 Tab 内部坐标转换为视图客户区坐标后，List 嵌入正好贴合
        m_tabCtrl.ClientToScreen(&rcTab);
        ScreenToClient(&rcTab);
        m_listGrid.MoveWindow(&rcTab);
    }
}

// WM_SIZE：每次 cx/cy 改变后重算控件位置（避免零尺寸断言）
void CPELoaderView::OnSize(UINT nType, int cx, int cy)
{
    CFormView::OnSize(nType, cx, cy);
    if (cx > 0 && cy > 0)
        ResizeControl();
}

#ifdef _DEBUG
void CPELoaderView::AssertValid() const
{
    CFormView::AssertValid();
}

void CPELoaderView::Dump(CDumpContext& dc) const
{
    CFormView::Dump(dc);
}

// 调试版：通过 RUNTIME_CLASS 动态类型检查保证文档类型正确
CPELoaderDoc* CPELoaderView::GetDocument() const
{
    ASSERT(m_pDocument->IsKindOf(RUNTIME_CLASS(CPELoaderDoc)));
    return (CPELoaderDoc*)m_pDocument;
}
#endif //_DEBUG

/////////////////////////////////////////////////////////////////////////////
// OnBnClickedBtnOpen — 点击 [打开文件] 按钮：
// 用 CFileDialog 列出常见 PE 后缀（.exe/.dll/.sys/.ocx/.scr/.drv），
// 成功选择后调用 Doc.LoadPEFile 进行解析。
/////////////////////////////////////////////////////////////////////////////
void CPELoaderView::OnBnClickedBtnOpen()
{
    CFileDialog dlg(TRUE, _T("exe"), NULL,
        OFN_FILEMUSTEXIST | OFN_HIDEREADONLY,
        _T("PE Files (*.exe;*.dll;*.sys;*.ocx;*.scr;*.drv)|*.exe;*.dll;*.sys;*.ocx;*.scr;*.drv|All Files (*.*)|*.*||"),
        this);

    if (dlg.DoModal() == IDOK)
    {
        CString strPath = dlg.GetPathName();
        CPELoaderDoc* pDoc = GetDocument();
        if (pDoc != NULL)
        {
            if (pDoc->LoadPEFile(strPath))
            {
                // LoadPEFile 内部已调用 UpdateAllViews，但这里同步刷新路径框 / 数据视图
                m_editFilePath.SetWindowText(strPath);
                UpdatePEData();
            }
        }
    }
}

/////////////////////////////////////////////////////////////////////////////
// OnDropFiles — WM_DROPFILES 消息处理（用户从文件管理器拖入本窗口）
// 策略：取第一个拖入的文件（多个同时拖入时只解析第一个，避免解析队列复杂度）
// 注意：DragFinish(hDropInfo) 必须调用以释放系统分配的 HDROP 内存。
/////////////////////////////////////////////////////////////////////////////
void CPELoaderView::OnDropFiles(HDROP hDropInfo)
{
    // DragQueryFile(iFile=0xFFFFFFFF) → 返回拖入的文件总数
    const int nFileCount = DragQueryFile(hDropInfo, 0xFFFFFFFF, NULL, 0);
    if (nFileCount > 0)
    {
        // 取索引为 0 的第一个文件的名字长度（不含 0）
        const UINT nLen = DragQueryFile(hDropInfo, 0, NULL, 0);
        if (nLen > 0)
        {
            CString strPath;
            LPTSTR lpszBuf = strPath.GetBuffer(nLen + 1);
            DragQueryFile(hDropInfo, 0, lpszBuf, nLen + 1);
            strPath.ReleaseBuffer();

            CPELoaderDoc* pDoc = GetDocument();
            if (pDoc != NULL)
            {
                if (pDoc->LoadPEFile(strPath))
                {
                    m_editFilePath.SetWindowText(strPath);
                    UpdatePEData();
                }
            }
        }
    }
    DragFinish(hDropInfo);
    CFormView::OnDropFiles(hDropInfo);
}

// TCN_SELCHANGE：用户切换 Tab 页 → 保存索引 → 重绘 ListCtrl
void CPELoaderView::OnSelchangeTabInfo(NMHDR* pNMHDR, LRESULT* pResult)
{
    m_nCurrentTab = m_tabCtrl.GetCurSel();
    UpdatePEData();
    *pResult = 0;
}

// 清空 ListCtrl：DeleteColumn 从 0 循环删直到返回 FALSE
void CPELoaderView::ClearAllData()
{
    m_listGrid.DeleteAllItems();
    while (m_listGrid.DeleteColumn(0));
}

void CPELoaderView::OnDraw(CDC* pDC)
{
    CDocument* pDoc = GetDocument();
    // TODO: 在此添加绘制代码（本工具全部用子控件，不需要 GDI 绘制）
}

/////////////////////////////////////////////////////////////////////////////
// UpdatePEData — 视图层的"主刷新"入口，每次切换 Tab / 成功解析后都调用一次
//   1. 先 ClearAllData 删掉旧列+旧行（每个 Fill*() 自己负责建新列头）
//   2. 若无有效 PE，显示"尚未加载有效的PE文件"占位提示行
//   3. 有有效 PE：根据 m_nCurrentTab switch 到对应的 Fill*()
/////////////////////////////////////////////////////////////////////////////
void CPELoaderView::UpdatePEData()
{
    ClearAllData();

    CPELoaderDoc* pDoc = GetDocument();
    if (pDoc == NULL) return;

    const PEResult& pe = pDoc->GetPEResult();

    // 同步路径框（避免菜单打开时路径行没刷新）
    if (!pe.strFilePath.IsEmpty())
    {
        m_editFilePath.SetWindowText(pe.strFilePath);
    }

    if (!pe.bValidPE)
    {
        // 未加载：显示简单引导提示
        SetListStyleGrid();
        InsertListColumn(0, _T("提示"), 300);
        int nItem = m_listGrid.InsertItem(0, _T("尚未加载有效的PE文件"));
        m_listGrid.SetItemText(nItem, 0, _T("请点击右上角 [打开文件] 按钮，或将PE文件(.exe/.dll/.sys等)拖入此窗口开始解析"));
        return;
    }

    // 分发到 7 个 Tab 页的填充方法
    switch (m_nCurrentTab)
    {
    case TAB_DOS_HEADER:       FillDOSHeader();         break;
    case TAB_FILE_HEADER:      FillFileHeader();        break;
    case TAB_OPTIONAL_HEADER:  FillOptionalHeader();    break;
    case TAB_SECTIONS:         FillSections();          break;
    case TAB_DATA_DIRECTORIES: FillDataDirectories();   break;
    case TAB_IMPORTS:          FillImports();           break;
    case TAB_EXPORTS:          FillExports();           break;
    default: break;
    }
}

/////////////////////////////////////////////////////////////////////////////
// FillFieldList — 通用 4 列字段填充器（Tab 0/1/2 共用）
// 列：分类 | 字段名 | 值 | 说明
/////////////////////////////////////////////////////////////////////////////
void CPELoaderView::FillFieldList(const std::vector<PEFieldInfo>& vecFields)
{
    SetListStyleGrid();
    InsertListColumn(0, _T("分类"),       120);
    InsertListColumn(1, _T("字段名"),     280);
    InsertListColumn(2, _T("值"),         450);
    InsertListColumn(3, _T("说明"),       350);

    int nRow = 0;
    for (auto& f : vecFields)
    {
        int nItem = m_listGrid.InsertItem(nRow, f.strCategory);
        m_listGrid.SetItemText(nItem, 1, f.strFieldName);
        m_listGrid.SetItemText(nItem, 2, f.strValue);
        m_listGrid.SetItemText(nItem, 3, f.strDescription);
        nRow++;
    }
}

void CPELoaderView::FillDOSHeader()
{
    CPELoaderDoc* pDoc = GetDocument();
    if (pDoc == NULL) return;
    FillFieldList(pDoc->GetPEResult().vecDOSHeader);
}

void CPELoaderView::FillFileHeader()
{
    CPELoaderDoc* pDoc = GetDocument();
    if (pDoc == NULL) return;
    FillFieldList(pDoc->GetPEResult().vecFileHeader);
}

void CPELoaderView::FillOptionalHeader()
{
    CPELoaderDoc* pDoc = GetDocument();
    if (pDoc == NULL) return;
    FillFieldList(pDoc->GetPEResult().vecOptionalHeader);
}

/////////////////////////////////////////////////////////////////////////////
// FillSections — Tab3 节表：7 列
// # | 节名称 | VirtualSize(hex+dec) | VirtualAddress | SizeOfRawData | PointerToRawData | Characteristics
/////////////////////////////////////////////////////////////////////////////
void CPELoaderView::FillSections()
{
    CPELoaderDoc* pDoc = GetDocument();
    if (pDoc == NULL) return;

    SetListStyleGrid();
    InsertListColumn(0, _T("#"),              40);
    InsertListColumn(1, _T("节名称 (Name)"),  120);
    InsertListColumn(2, _T("VirtualSize"),    120);
    InsertListColumn(3, _T("VirtualAddress"), 130);
    InsertListColumn(4, _T("SizeOfRawData"),  130);
    InsertListColumn(5, _T("PointerToRawData"),140);
    InsertListColumn(6, _T("Characteristics"),800);

    const auto& vec = pDoc->GetPEResult().vecSections;
    for (size_t i = 0; i < vec.size(); i++)
    {
        CString strIdx; strIdx.Format(_T("%zu"), i);
        int nItem = m_listGrid.InsertItem((int)i, strIdx);
        const auto& s = vec[i];
        m_listGrid.SetItemText(nItem, 1, s.strName);
        CString strVS; strVS.Format(_T("0x%08X (%u)"), s.dwVirtualSize, s.dwVirtualSize);
        m_listGrid.SetItemText(nItem, 2, strVS);
        CString strVA; strVA.Format(_T("0x%08X"), s.dwVirtualAddress);
        m_listGrid.SetItemText(nItem, 3, strVA);
        CString strSRD; strSRD.Format(_T("0x%08X (%u)"), s.dwSizeOfRawData, s.dwSizeOfRawData);
        m_listGrid.SetItemText(nItem, 4, strSRD);
        CString strPRD; strPRD.Format(_T("0x%08X"), s.dwPointerToRawData);
        m_listGrid.SetItemText(nItem, 5, strPRD);
        m_listGrid.SetItemText(nItem, 6, s.strCharacteristics);
    }
}

/////////////////////////////////////////////////////////////////////////////
// FillDataDirectories — Tab4 16个数据目录：5列
// # | 名称 | VirtualAddress | Size | 状态(存在/未使用)
/////////////////////////////////////////////////////////////////////////////
void CPELoaderView::FillDataDirectories()
{
    CPELoaderDoc* pDoc = GetDocument();
    if (pDoc == NULL) return;

    SetListStyleGrid();
    InsertListColumn(0, _T("#"),              40);
    InsertListColumn(1, _T("名称"),           260);
    InsertListColumn(2, _T("VirtualAddress"), 150);
    InsertListColumn(3, _T("Size"),           150);
    InsertListColumn(4, _T("状态"),           120);

    const auto& vec = pDoc->GetPEResult().vecDataDirectories;
    for (size_t i = 0; i < vec.size(); i++)
    {
        CString strIdx; strIdx.Format(_T("%zu"), i);
        int nItem = m_listGrid.InsertItem((int)i, strIdx);
        const auto& d = vec[i];
        m_listGrid.SetItemText(nItem, 1, d.strName);
        CString strVA; strVA.Format(_T("0x%08X"), d.dwVirtualAddress);
        m_listGrid.SetItemText(nItem, 2, strVA);
        CString strSz; strSz.Format(_T("0x%08X (%u)"), d.dwSize, d.dwSize);
        m_listGrid.SetItemText(nItem, 3, strSz);
        m_listGrid.SetItemText(nItem, 4, d.strDescription);
    }
}

/////////////////////////////////////////////////////////////////////////////
// FillImports — Tab5 导入表：按 DLL 分组，每个函数一行
// 列：# | DLL名称（仅每个DLL首行显示） | 序号/Hint(十进制+hex) | 导入函数名
// 特殊情况：
//   * 某些 DLL 只有 IAT 但无 INT 条目 → 显示 "(无命名导入，仅按序号或边界为空)"
//   * 按序号导入的函数：函数名列显示 "(按序号导入 #N)"
/////////////////////////////////////////////////////////////////////////////
void CPELoaderView::FillImports()
{
    CPELoaderDoc* pDoc = GetDocument();
    if (pDoc == NULL) return;

    SetListStyleGrid();
    InsertListColumn(0, _T("#"),              40);
    InsertListColumn(1, _T("DLL名称"),        180);
    InsertListColumn(2, _T("序号/Hint"),      100);
    InsertListColumn(3, _T("导入函数名"),     500);

    const auto& vec = pDoc->GetPEResult().vecImports;
    int nRow = 0;
    if (vec.empty())
    {
        int nItem = m_listGrid.InsertItem(0, _T("0"));
        m_listGrid.SetItemText(nItem, 1, _T("(无导入表)"));
        return;
    }
    for (size_t i = 0; i < vec.size(); i++)
    {
        const auto& imp = vec[i];
        if (imp.vecFunctions.empty())
        {
            // 无函数条目：占位行
            CString strIdx; strIdx.Format(_T("%d"), nRow);
            int nItem = m_listGrid.InsertItem(nRow, strIdx);
            m_listGrid.SetItemText(nItem, 1, imp.strDllName);
            m_listGrid.SetItemText(nItem, 2, _T("-"));
            m_listGrid.SetItemText(nItem, 3, _T("(无命名导入，仅按序号或边界为空)"));
            nRow++;
        }
        else
        {
            // 按函数展开：DLL 名只在第一个函数行显示，后续行留空形成"合并单元格"观感
            for (size_t j = 0; j < imp.vecFunctions.size(); j++)
            {
                CString strIdx; strIdx.Format(_T("%d"), nRow);
                int nItem = m_listGrid.InsertItem(nRow, strIdx);
                if (j == 0)
                    m_listGrid.SetItemText(nItem, 1, imp.strDllName);
                else
                    m_listGrid.SetItemText(nItem, 1, _T(""));

                const auto& fn = imp.vecFunctions[j];
                CString strHint; strHint.Format(_T("%u (0x%X)"), fn.first, fn.first);
                m_listGrid.SetItemText(nItem, 2, strHint);
                m_listGrid.SetItemText(nItem, 3, fn.second);
                nRow++;
            }
        }
    }
}

/////////////////////////////////////////////////////////////////////////////
// FillExports — Tab6 导出表：6列
// # | DLL名称(仅首行) | Base(仅首行) | 实际Ordinal(十进制+hex) | Hint/名字表索引 | 函数名
// 注：仅列出命名导出（NumberOfNames 条）。纯序号导出的函数无名字指针，
//     需查 AddressOfFunctions 全表，本工具暂不枚举（与常见 PE 工具行为一致）。
/////////////////////////////////////////////////////////////////////////////
void CPELoaderView::FillExports()
{
    CPELoaderDoc* pDoc = GetDocument();
    if (pDoc == NULL) return;

    SetListStyleGrid();
    InsertListColumn(0, _T("#"),          50);
    InsertListColumn(1, _T("DLL名称"),    180);
    InsertListColumn(2, _T("Base"),       80);
    InsertListColumn(3, _T("序号 (Ordinal)"),130);
    InsertListColumn(4, _T("Hint/索引"),  100);
    InsertListColumn(5, _T("导出函数名"), 500);

    const PEExportInfo& exp = pDoc->GetPEResult().exportInfo;

    if (exp.vecExports.empty())
    {
        int nItem = m_listGrid.InsertItem(0, _T("0"));
        m_listGrid.SetItemText(nItem, 1, exp.strDllName.IsEmpty() ? _T("(无导出表)") : exp.strDllName);
        CString strBase; strBase.Format(_T("%u"), exp.dwBase);
        m_listGrid.SetItemText(nItem, 2, strBase);
        m_listGrid.SetItemText(nItem, 3, _T("-"));
        m_listGrid.SetItemText(nItem, 4, _T("-"));
        m_listGrid.SetItemText(nItem, 5, _T("(无命名导出函数)"));
        return;
    }

    CString strBase; strBase.Format(_T("%u"), exp.dwBase);
    for (size_t i = 0; i < exp.vecExports.size(); i++)
    {
        CString strIdx; strIdx.Format(_T("%zu"), i);
        int nItem = m_listGrid.InsertItem((int)i, strIdx);
        // 仅首行显示 DLL 名与 Base，视觉上类似 Excel 合并单元格
        if (i == 0)
            m_listGrid.SetItemText(nItem, 1, exp.strDllName);
        else
            m_listGrid.SetItemText(nItem, 1, _T(""));

        if (i == 0)
            m_listGrid.SetItemText(nItem, 2, strBase);
        else
            m_listGrid.SetItemText(nItem, 2, _T(""));

        const auto& e = exp.vecExports[i];
        DWORD dwOrd = std::get<0>(e);
        WORD wHint  = std::get<1>(e);
        const CString& strName = std::get<2>(e);
        CString strOrd; strOrd.Format(_T("%u (0x%X)"), dwOrd, dwOrd);
        m_listGrid.SetItemText(nItem, 3, strOrd);
        CString strHint; strHint.Format(_T("%u"), wHint);
        m_listGrid.SetItemText(nItem, 4, strHint);
        m_listGrid.SetItemText(nItem, 5, strName);
    }
}
