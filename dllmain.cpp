#include "pch.h"
#include "ProcessMonitorDLL.h"
#include <windows.h>

// 全局监控器实例
static ProcessMonitor* g_pMonitor = nullptr;

// DLL 入口函数
BOOL APIENTRY DllMain(HMODULE hModule,
    DWORD  ul_reason_for_call,
    LPVOID lpReserved
)
{
    switch (ul_reason_for_call)
    {
    case DLL_PROCESS_ATTACH:
        // 当 DLL 被加载到进程时调用
        // 初始化监控器实例
        g_pMonitor = new (std::nothrow) ProcessMonitor();
        if (!g_pMonitor)
        {
            return FALSE; // 初始化失败，DLL 加载失败
        }
        // 禁用线程附件通知，提高性能
        DisableThreadLibraryCalls(hModule);
        break;

    case DLL_THREAD_ATTACH:
        // 当新线程创建时调用（通常不需要处理）
        break;

    case DLL_THREAD_DETACH:
        // 当线程退出时调用（通常不需要处理）
        break;

    case DLL_PROCESS_DETACH:
        // 当 DLL 从进程卸载时调用
        // 停止监控并释放资源
        if (g_pMonitor)
        {
            g_pMonitor->Stop();
            delete g_pMonitor;
            g_pMonitor = nullptr;
        }
        break;
    }
    return TRUE;
}

// 导出函数：开始监控进程启动事件
extern "C" __declspec(dllexport) bool StartMonitoring(ProcessCallback callback)
{
    if (g_pMonitor)
    {
        return g_pMonitor->Start(callback);
    }
    return false;
}

// 导出函数：停止监控进程启动事件
extern "C" __declspec(dllexport) void StopMonitoring()
{
    if (g_pMonitor)
    {
        g_pMonitor->Stop();
    }
}
