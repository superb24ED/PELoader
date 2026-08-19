Windows PE Loader 解析工具
==============================

环境要求:
    - Visual Studio 2026 (或 VS2017/VS2019/VS2022 及更新版本)
    - MFC 组件（在 Visual Studio Installer 中勾选 "使用 C++ 的桌面开发" -> MFC）

项目文件:
    - PELoader.sln            解决方案
    - PELoader.vcxproj        MSBuild 项目文件
    - Resource.h              资源ID定义
    - stdafx.h/.cpp           预编译头
    - targetver.h             平台版本头
    - PELoader.h/.cpp         CWinApp 应用程序主类
    - MainFrm.h/.cpp          主框架窗口
    - PELoaderDoc.h/.cpp      文档类（调用PEParser解析）
    - PELoaderView.h/.cpp     视图类（显示、拖拽、列表）
    - PEParser.h/.cpp         PE 解析引擎
    - PELoader.rc             资源脚本 (对话框/菜单/工具栏/图标)
    - res/PELoader.ico        应用程序图标
    - res/PELoader.rc2        非编辑资源
    - res/Toolbar.bmp         工具栏位图

使用方式:
    1. 双击 PELoader.sln 用 Visual Studio 打开
    2. 选择 "Debug|x64" 或 "Release|x64"（或Win32）
    3. 生成解决方案 (Ctrl+Shift+B)
    4. 运行 (F5)
    5. 在程序中：
       - 点击 "打开文件..." 按钮选择PE文件
       - 或直接把 .exe/.dll/.sys 等文件拖入窗口
       - 通过上部 Tab 页切换查看不同结构
         DOS头、文件头、可选头、节表、数据目录、导入表、导出表

功能模块:
    * CPEParser::ParseFile          解析入口
    * RVAtoFOA                      RVA->文件偏移转换
    * 节表: Name/VirtualSize/VA/SizeOfRawData/PointerToRawData/Characteristics
    * 导入表: 每个 DLL + 导入函数（按名称/Hint/序号）
    * 导出表: DLL名/Base/函数列表(Ordinal/Hint/Name)
    * 数据目录: 16个标准目录项 RVA + Size
