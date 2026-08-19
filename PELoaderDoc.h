#pragma once

#include "PEParser.h"

/////////////////////////////////////////////////////////////////////////////
// CPELoaderDoc — MFC 文档类（CDocument 派生），文档视图架构的"数据持有端"
// 职责：
//   * 持有唯一的 CPEParser 解析器实例 m_parser
//   * 持有唯一的 PEResult 解析结果 m_peResult（只读通过 GetPEResult() 暴露给视图）
//   * 提供 LoadPEFile() 统一入口：解析失败弹 MessageBox，成功则 UpdateAllViews
//   * 重写 OnOpenDocument() 使"文件→打开"标准 MFC 菜单路径也走解析流程
// 视图 (CPELoaderView) 通过 GetDocument()->GetPEResult() 获取解析结果并显示。
/////////////////////////////////////////////////////////////////////////////
class CPELoaderDoc : public CDocument
{
protected: // 仅从序列化创建
    CPELoaderDoc() noexcept;
    DECLARE_DYNCREATE(CPELoaderDoc)

// 特性
public:
    // 获取所属 CPELoaderApp（用于访问 MFC App 级状态）
    CPELoaderApp* GetApp() const;

// 操作（供 UI 调用的核心 API）
public:
    // 对外：解析指定路径的 PE 文件
    // 返回 TRUE=解析成功，可通过 GetPEResult() 读取结构化数据
    // 返回 FALSE=失败，会先弹 AfxMessageBox 显示错误信息
    BOOL LoadPEFile(LPCTSTR lpszFilePath);

    // 获取只读引用的解析结果（供 View 层填充表格使用）
    const PEResult& GetPEResult() const { return m_peResult; }

    // 快速判断当前是否有可用的 PE 数据
    BOOL IsPELoaded() const { return m_peResult.bValidPE; }

// 重写
public:
    virtual BOOL OnNewDocument();       // SDI 新建文档：清空 PEResult
    virtual void Serialize(CArchive& ar); // 序列化（本程序未实现，留空）

// 实现
public:
    virtual ~CPELoaderDoc();
#ifdef _DEBUG
    virtual void AssertValid() const;
    virtual void Dump(CDumpContext& dc) const;
#endif

protected:
    // 拦截"文件→打开"标准路径，把用户选择的文件交给 LoadPEFile 解析
    virtual BOOL OnOpenDocument(LPCTSTR lpszPathName);

private:
    CPEParser m_parser;   // 解析器实例（单文档生命周期内复用）
    PEResult  m_peResult; // 解析结果（View 层的数据源）

protected:
    DECLARE_MESSAGE_MAP()
};
