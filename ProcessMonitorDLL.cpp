#include "pch.h"
#define PROCESS_MONITOR_EXPORTS
#include "ProcessMonitorDLL.h"
#include <windows.h>
#include <wrl.h>
#include <comdef.h>
#include <Wbemidl.h>
#include <tlhelp32.h>
#include <tchar.h>
#include <strsafe.h>
#include <bcrypt.h>
#include <psapi.h>
#include <string>
#include <exception>

#pragma comment(lib, "wbemuuid.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "psapi.lib")

using namespace Microsoft::WRL;

// 全局变量
HMODULE g_hModule = NULL;
HANDLE g_hStopEvent = NULL;
HANDLE g_hThread = NULL;
PROCESS_STARTED_CALLBACK g_pCallback = NULL;

// 向前声明
DWORD WINAPI MonitorThread(LPVOID lpParam);
std::wstring GetProcessPath(DWORD processId);
bool CalculateFileHash(const std::wstring& filePath, std::wstring& hash);

// DLL 入口点
BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved)
{
    switch (ul_reason_for_call)
    {
    case DLL_PROCESS_ATTACH:
        g_hModule = hModule;
        g_hStopEvent = CreateEvent(NULL, TRUE, FALSE, NULL);
        DisableThreadLibraryCalls(hModule);
        break;
    case DLL_THREAD_ATTACH:
    case DLL_THREAD_DETACH:
        break;
    case DLL_PROCESS_DETACH:
        StopMonitoring();
        if (g_hStopEvent)
        {
            CloseHandle(g_hStopEvent);
            g_hStopEvent = NULL;
        }
        break;
    }
    return TRUE;
}

// 开始监控进程启动
PROCESS_MONITOR_API bool __stdcall StartMonitoring(PROCESS_STARTED_CALLBACK pCallback)
{
    if (g_hThread != NULL || pCallback == NULL)
        return false;

    g_pCallback = pCallback;

    g_hThread = CreateThread(
        NULL,                   // 默认安全属性
        0,                      // 默认栈大小
        MonitorThread,          // 线程函数
        NULL,                   // 传递给线程函数的参数
        0,                      // 立即运行线程
        NULL);                  // 不获取线程ID

    return g_hThread != NULL;
}

// 停止监控进程启动
PROCESS_MONITOR_API void __stdcall StopMonitoring()
{
    if (g_hStopEvent)
        SetEvent(g_hStopEvent);

    if (g_hThread)
    {
        WaitForSingleObject(g_hThread, INFINITE);
        CloseHandle(g_hThread);
        g_hThread = NULL;
    }

    g_pCallback = NULL;
}

// 监控线程函数
DWORD WINAPI MonitorThread(LPVOID lpParam)
{
    HRESULT hres;

    // 初始化 COM
    hres = CoInitializeEx(0, COINIT_APARTMENTTHREADED);
    if (FAILED(hres))
        return 1;

    // 设置 COM 安全级别
    hres = CoInitializeSecurity(
        NULL,
        -1,                          // COM 身份验证
        NULL,                        // 授权服务
        NULL,                        // 保留
        RPC_C_AUTHN_LEVEL_DEFAULT,   // 默认身份验证 
        RPC_C_IMP_LEVEL_IMPERSONATE, // 默认模拟级别
        NULL,                        // 身份验证信息
        EOAC_NONE,                   // 额外的能力
        NULL                         // 保留
    );

    if (FAILED(hres))
    {
        CoUninitialize();
        return 1;
    }

    // 连接到 WMI
    ComPtr<IWbemLocator> pLoc;
    hres = CoCreateInstance(
        CLSID_WbemLocator,
        0,
        CLSCTX_INPROC_SERVER,
        IID_IWbemLocator,
        (LPVOID*)&pLoc
    );

    if (FAILED(hres))
    {
        CoUninitialize();
        return 1;
    }

    ComPtr<IWbemServices> pSvc;
    hres = pLoc->ConnectServer(
        _bstr_t(L"ROOT\\CIMV2"), // WMI 命名空间
        NULL,                    // 用户名
        NULL,                    // 密码
        0,                       // 本地化
        NULL,                    // 安全标志
        0,                       // Authority
        0,                       // 上下文
        &pSvc                    // IWbemServices 接口指针
    );

    if (FAILED(hres))
    {
        CoUninitialize();
        return 1;
    }

    // 设置客户端和 WMI 服务之间的安全级别
    hres = CoSetProxyBlanket(
        pSvc.Get(),                // 代理接口
        RPC_C_AUTHN_WINNT,         // 身份验证服务
        RPC_C_AUTHZ_NONE,          // 授权服务
        NULL,                      // 服务器主体名称
        RPC_C_AUTHN_LEVEL_CALL,    // 身份验证级别
        RPC_C_IMP_LEVEL_IMPERSONATE,// 模拟级别
        NULL,                      // 身份验证信息
        EOAC_NONE                  // 额外的能力
    );

    if (FAILED(hres))
    {
        CoUninitialize();
        return 1;
    }

    // 注册进程创建事件通知
    ComPtr<EventSink> pEventSink = Make<EventSink>();
    if (!pEventSink)
    {
        CoUninitialize();
        return 1;
    }

    ComPtr<IWbemObjectSink> pSink = pEventSink.Get();

    hres = pSvc->ExecNotificationQueryAsync(
        _bstr_t("WQL"),
        _bstr_t("SELECT * FROM Win32_ProcessStartTrace"),
        WBEM_FLAG_SEND_STATUS,
        NULL,
        pSink.Get()
    );

    if (FAILED(hres))
    {
        CoUninitialize();
        return 1;
    }

    // 等待停止事件
    WaitForSingleObject(g_hStopEvent, INFINITE);

    // 取消通知
    pSvc->CancelAsyncCall(pSink.Get());

    // 清理
    CoUninitialize();
    return 0;
}

// 获取进程路径
std::wstring GetProcessPath(DWORD processId)
{
    std::wstring path;
    HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, processId);

    if (hProcess != NULL)
    {
        WCHAR szExePath[MAX_PATH];
        if (GetModuleFileNameExW(hProcess, NULL, szExePath, MAX_PATH))
        {
            path = szExePath;
        }
        CloseHandle(hProcess);
    }

    return path;
}

// 计算文件哈希值 (SHA-256)
bool CalculateFileHash(const std::wstring& filePath, std::wstring& hash)
{
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    HANDLE hFile = INVALID_HANDLE_VALUE;
    DWORD cbData = 0, cbHash = 0, cbBytes = 0;
    PBYTE pbHash = NULL;
    bool success = false;

    try
    {
        // 打开算法提供程序
        if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0) != 0)
            throw std::exception("BCryptOpenAlgorithmProvider failed");

        // 获取哈希对象的大小
        if (BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, (PBYTE)&cbData, sizeof(DWORD), &cbBytes, 0) != 0 || cbBytes != sizeof(DWORD))
            throw std::exception("BCryptGetProperty failed");

        // 创建哈希对象
        if (BCryptCreateHash(hAlg, &hHash, NULL, 0, NULL, 0, 0) != 0)
            throw std::exception("BCryptCreateHash failed");

        // 打开文件
        hFile = CreateFileW(filePath.c_str(), GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
        if (hFile == INVALID_HANDLE_VALUE)
            throw std::exception("CreateFile failed");

        // 读取文件内容并更新哈希
        BYTE buffer[4096];
        DWORD bytesRead;
        while (ReadFile(hFile, buffer, sizeof(buffer), &bytesRead, NULL) && bytesRead > 0)
        {
            if (BCryptHashData(hHash, buffer, bytesRead, 0) != 0)
                throw std::exception("BCryptHashData failed");
        }

        // 获取哈希大小
        if (BCryptGetProperty(hAlg, BCRYPT_HASH_LENGTH, (PBYTE)&cbHash, sizeof(DWORD), &cbBytes, 0) != 0 || cbBytes != sizeof(DWORD))
            throw std::exception("BCryptGetProperty failed");

        // 分配哈希缓冲区
        pbHash = (PBYTE)LocalAlloc(LPTR, cbHash);
        if (!pbHash)
            throw std::exception("LocalAlloc failed");

        // 完成哈希
        if (BCryptFinishHash(hHash, pbHash, cbHash, 0) != 0)
            throw std::exception("BCryptFinishHash failed");

        // 转换为十六进制字符串
        WCHAR hex[3];
        for (DWORD i = 0; i < cbHash; i++)
        {
            swprintf_s(hex, L"%02X", pbHash[i]);
            hash += hex;
        }

        success = true;
    }
    catch (const std::exception&)
    {
        success = false;
    }

    // 清理资源
    if (pbHash) LocalFree(pbHash);
    if (hFile != INVALID_HANDLE_VALUE) CloseHandle(hFile);
    if (hHash) BCryptDestroyHash(hHash);
    if (hAlg) BCryptCloseAlgorithmProvider(hAlg, 0);

    return success;
}

// 事件接收器实现
HRESULT EventSink::Indicate(long lObjectCount, IWbemClassObject** apObjArray)
{
    HRESULT hres = S_OK;

    for (int i = 0; i < lObjectCount; i++)
    {
        _variant_t vtProcessName, vtProcessId;

        // 获取进程名称
        hres = apObjArray[i]->Get(L"ProcessName", 0, &vtProcessName, 0, 0);
        if (FAILED(hres)) continue;

        // 获取进程ID
        hres = apObjArray[i]->Get(L"ProcessID", 0, &vtProcessId, 0, 0);
        if (FAILED(hres) || vtProcessId.vt != VT_UI4) continue;

        // 获取进程路径
        std::wstring processPath = GetProcessPath(vtProcessId.ulVal);
        if (processPath.empty()) continue;

        // 计算文件哈希
        std::wstring hash;
        if (!CalculateFileHash(processPath, hash)) continue;

        // 调用回调函数
        if (g_pCallback)
        {
            g_pCallback(
                vtProcessId.ulVal,
                vtProcessName.bstrVal,
                processPath.c_str(),
                hash.c_str()
            );
        }
    }

    return WBEM_S_NO_ERROR;
}

HRESULT EventSink::QueryInterface(REFIID riid, void** ppv)
{
    if (riid == IID_IUnknown || riid == IID_IWbemObjectSink)
    {
        *ppv = static_cast<IWbemObjectSink*>(this);
        AddRef();
        return WBEM_S_NO_ERROR;
    }
    return E_NOINTERFACE;
}

ULONG EventSink::AddRef()
{
    return InterlockedIncrement(&m_lRef);
}

ULONG EventSink::Release()
{
    LONG lRef = InterlockedDecrement(&m_lRef);
    if (lRef == 0)
        delete this;
    return lRef;
}

HRESULT EventSink::SetStatus(LONG lFlags, HRESULT hResult, BSTR strParam, IWbemClassObject* pObjParam)
{
    return WBEM_S_NO_ERROR;
}
