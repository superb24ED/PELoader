#pragma once

#include "resource.h"
#include "PEParser.h"

class CPELoaderDoc;

class CPELoaderApp : public CWinApp
{
public:
    CPELoaderApp() noexcept;

    // 重写
public:
    virtual BOOL InitInstance();
    virtual int ExitInstance();

    // 实现
    afx_msg void OnAppAbout();
    DECLARE_MESSAGE_MAP()
};

extern CPELoaderApp theApp;
