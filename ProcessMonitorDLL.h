#pragma once

#include <windows.h>

// 回调函数类型定义
typedef void(__stdcall* PROCESS_STARTED_CALLBACK)(
    DWORD processId,
    LPCWSTR processName,
    LPCWSTR processPath,
    LPCWSTR hash
    );

// 导出函数声明
#ifdef PROCESS_MONITOR_EXPORTS
#define PROCESS_MONITOR_API __declspec(dllexport)
#else
#define PROCESS_MONITOR_API __declspec(dllimport)
#endif

// 开始监控进程启动
extern "C" PROCESS_MONITOR_API bool __stdcall StartMonitoring(PROCESS_STARTED_CALLBACK pCallback);

// 停止监控进程启动
extern "C" PROCESS_MONITOR_API void __stdcall StopMonitoring();

// 事件接收器类声明
class EventSink : public IWbemObjectSink
{
private:
    LONG m_lRef;

public:
    EventSink() : m_lRef(1) {}
    ~EventSink() {}

    // IUnknown实现
    virtual ULONG STDMETHODCALLTYPE AddRef();
    virtual ULONG STDMETHODCALLTYPE Release();
    virtual HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv);

    // IWbemObjectSink实现
    virtual HRESULT STDMETHODCALLTYPE Indicate(long lObjectCount, IWbemClassObject** apObjArray);
    virtual HRESULT STDMETHODCALLTYPE SetStatus(LONG lFlags, HRESULT hResult, BSTR strParam, IWbemClassObject* pObjParam);
};
