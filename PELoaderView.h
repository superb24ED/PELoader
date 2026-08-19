#pragma once

#include "PEParser.h"

/////////////////////////////////////////////////////////////////////////////
// CPELoaderView — 主窗口的表单视图（CFormView 派生），承载全部交互 UI
//
// UI 控件构成（IDD=IDD_PELOADER_FORM，从上到下）：
//   ① m_stcFilePath : 静态文字 "文件路径:"
//   ② m_editFilePath: 只读编辑框，显示当前解析的 PE 路径
//   ③ m_btnOpen     : [打开文件] 按钮，弹出 CFileDialog 选 PE
//   ④ m_stcDropHint : 静态文字提示"请将文件拖入此处..."
//   ⑤ m_tabCtrl     : CTabCtrl，7 个 Tab 页，对应 PEResult 的 7 类数据
//   ⑥ m_listGrid    : CListCtrl (LVS_REPORT)，类 Excel 网格展示当前 Tab 的数据
//
// 7 个 Tab 索引（定义在 Resource.h）：
//   TAB_DOS_HEADER(0) / TAB_FILE_HEADER(1) / TAB_OPTIONAL_HEADER(2) /
//   TAB_SECTIONS(3) / TAB_DATA_DIRECTORIES(4) / TAB_IMPORTS(5) / TAB_EXPORTS(6)
//
// 交互：
//   * OnDropFiles      → 接收拖拽文件（仅取第一个文件）调用 Doc 的 LoadPEFile
//   * OnBnClickedBtnOpen → 模态对话框选择 PE → LoadPEFile
//   * OnSelchangeTabInfo → Tab 切换时重绘 ListCtrl
//   * OnSize           → 手动 ResizeControl 做动态布局（CFormView 不支持 Win32 布局）
/////////////////////////////////////////////////////////////////////////////
class CPELoaderView : public CFormView
{
protected: // 仅从序列化创建
    CPELoaderView() noexcept;
    DECLARE_DYNCREATE(CPELoaderView)

public:
    enum { IDD = IDD_PELOADER_FORM };
    // MFC 调试版 / 发布版的 GetDocument 实现不同（发布版用 inline 强转，调试版走 RTTI）
    CPELoaderDoc* GetDocument() const;

public:
    virtual BOOL PreCreateWindow(CREATESTRUCT& cs);
    virtual void OnInitialUpdate(); // 首次创建后初始化控件 + 启用拖拽

protected:
    virtual void DoDataExchange(CDataExchange* pDX); // DDX_Control 把控件 ID 绑到成员变量
    virtual void OnDraw(CDC* pDC); // 重写以绘制该视图（本程序用控件而非 GDI，留空）

// 操作（供 Doc/外部调用）
public:
    void UpdatePEData();  // 根据 Doc->GetPEResult() 重绘当前 Tab 对应表格
    void ClearAllData();  // 清空 ListCtrl 的列和行

// 实现
public:
    virtual ~CPELoaderView();
#ifdef _DEBUG
    virtual void AssertValid() const;
    virtual void Dump(CDumpContext& dc) const;
#endif

protected:
    // 4 个核心消息处理函数
    afx_msg void OnBnClickedBtnOpen();          // [打开文件] 按钮
    afx_msg void OnDropFiles(HDROP hDropInfo);  // WM_DROPFILES 拖拽接收
    afx_msg void OnSelchangeTabInfo(NMHDR* pNMHDR, LRESULT* pResult); // Tab 切换
    afx_msg void OnSize(UINT nType, int cx, int cy); // WM_SIZE 自适应布局
    DECLARE_MESSAGE_MAP()

private:
    // ---------- 控件成员 ----------
    CTabCtrl    m_tabCtrl;       // Tab 选择器（7 个页）
    CListCtrl   m_listGrid;      // 类 Excel 表格展示
    CButton     m_btnOpen;       // 打开按钮
    CStatic     m_stcFilePath;   // "文件路径:" 标签
    CEdit       m_editFilePath;  // 只读路径显示框
    CStatic     m_stcDropHint;   // 拖拽提示标签

    int         m_nCurrentTab;   // 当前 Tab 索引

    // ---------- 初始化方法 ----------
    void InitTabControl();       // 插入 7 个 Tab 文本
    void InitListControl();      // 设置 Grid/FULLROWSELECT/DOUBLEBUFFER 等样式
    void ResizeControl();        // 根据窗口大小手动 MoveWindow 所有控件（因不用静态布局）

    // ---------- 7 个 Tab 的填充实现 ----------
    void FillDOSHeader();        // Tab 0: DOS头
    void FillFileHeader();       // Tab 1: File头
    void FillOptionalHeader();   // Tab 2: Optional头
    void FillSections();         // Tab 3: 节表 (7列)
    void FillDataDirectories();  // Tab 4: 数据目录 (5列)
    void FillImports();          // Tab 5: 导入表 (DLL分组, 4列)
    void FillExports();          // Tab 6: 导出表 (6列)

    // ---------- 通用辅助 ----------
    // 通用 4 列字段填充（DOS/File/Optional 三类字段共用）
    void FillFieldList(const std::vector<PEFieldInfo>& vecFields);
    // 设置 ListCtrl 的扩展样式（网格/整行选择/双缓冲/列拖曳）
    void SetListStyleGrid();
    // 包装 InsertColumn(LVCFMT_LEFT) 简化调用
    void InsertListColumn(int nCol, LPCTSTR lpszText, int nWidth);
};

#ifndef _DEBUG  // PELoaderView.cpp 中的调试版本
inline CPELoaderDoc* CPELoaderView::GetDocument() const
   { return reinterpret_cast<CPELoaderDoc*>(m_pDocument); }
#endif
