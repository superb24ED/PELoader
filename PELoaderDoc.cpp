#include "stdafx.h"
#include "PELoader.h"
#include "PELoaderDoc.h"

#ifdef _DEBUG
#define new DEBUG_NEW
#endif

/////////////////////////////////////////////////////////////////////////////
// CPELoaderDoc — 文档类实现
// 文档类职责：持有 PE 解析数据（不直接接触 UI），解析成功后通过 UpdateAllViews
// 通知所有关联视图刷新。本程序是 SDI 单文档单视图，所以只有一个 CPELoaderView。
/////////////////////////////////////////////////////////////////////////////

IMPLEMENT_DYNCREATE(CPELoaderDoc, CDocument)

BEGIN_MESSAGE_MAP(CPELoaderDoc, CDocument)
END_MESSAGE_MAP()

// 构造：SDI 应用启动时框架会创建唯一文档对象
CPELoaderDoc::CPELoaderDoc() noexcept
{
    // TODO: 在此添加一次性构造代码
}

CPELoaderDoc::~CPELoaderDoc()
{
}

// SDI "新建文档"（框架创建、Ctrl+N 触发）：清空已缓存的 PE 数据
BOOL CPELoaderDoc::OnNewDocument()
{
    if (!CDocument::OnNewDocument())
        return FALSE;

    // (SDI 文档会被反复重用，所以每次新建都必须显式 reset)
    m_peResult.Clear();
    return TRUE;
}

// MFC 标准序列化（本工具不读写文档，留空以保持 MFC 框架完整性）
void CPELoaderDoc::Serialize(CArchive& ar)
{
    if (ar.IsStoring())
    {
        // TODO: 在此添加存储代码
    }
    else
    {
        // TODO: 在此添加加载代码
    }
}

#ifdef _DEBUG
void CPELoaderDoc::AssertValid() const
{
    CDocument::AssertValid();
}

void CPELoaderDoc::Dump(CDumpContext& dc) const
{
    CDocument::Dump(dc);
}
#endif //_DEBUG

// 获取所属 CWinApp 派生类（CPELoaderApp）
CPELoaderApp* CPELoaderDoc::GetApp() const
{
    return STATIC_DOWNCAST(CPELoaderApp, AfxGetApp());
}

/////////////////////////////////////////////////////////////////////////////
// OnOpenDocument — 当用户从主菜单"文件→打开"选择文件时，MFC 框架回调
// 拦截默认行为（框架仅会 SetPathName），将路径转交给 LoadPEFile 进行 PE 解析。
/////////////////////////////////////////////////////////////////////////////
BOOL CPELoaderDoc::OnOpenDocument(LPCTSTR lpszPathName)
{
    if (!CDocument::OnOpenDocument(lpszPathName))
        return FALSE;

    // 解析 PE，错误提示由 LoadPEFile 自行弹框
    return LoadPEFile(lpszPathName);
}

/////////////////////////////////////////////////////////////////////////////
// LoadPEFile — 解析 PE 文件的统一入口（按钮打开 / 拖拽 / 菜单打开都会走到这）
// 步骤：
//   1. 清空旧结果 m_peResult.Clear()
//   2. 调用 m_parser.ParseFile 解析指定路径
//   3. 解析失败：AfxMessageBox 弹错误信息，返回 FALSE
//   4. 解析成功：UpdateAllViews 通知 View 刷新表格；SetPathName 更新主窗口标题路径
/////////////////////////////////////////////////////////////////////////////
BOOL CPELoaderDoc::LoadPEFile(LPCTSTR lpszFilePath)
{
    m_peResult.Clear();
    if (!m_parser.ParseFile(lpszFilePath, m_peResult))
    {
        AfxMessageBox(m_peResult.strErrorMsg);
        return FALSE;
    }
    // 通知所有绑定的 View 刷新显示（本程序只有 1 个 CPELoaderView）
    UpdateAllViews(NULL);
    // 把路径写到主窗口标题栏下方（SDI 标准行为）
    SetPathName(lpszFilePath);
    return TRUE;
}
