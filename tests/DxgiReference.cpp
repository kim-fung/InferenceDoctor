#include <windows.h>
#include <dxgi.h>
#include <cstddef>
#include <cstdio>

int main()
{
    std::printf("{\"Layout\":[%zu,%zu,%zu,%zu,%zu,%zu],\"Adapters\":[",
        sizeof(DXGI_ADAPTER_DESC1), offsetof(DXGI_ADAPTER_DESC1, DedicatedVideoMemory),
        offsetof(DXGI_ADAPTER_DESC1, DedicatedSystemMemory), offsetof(DXGI_ADAPTER_DESC1, SharedSystemMemory),
        offsetof(DXGI_ADAPTER_DESC1, AdapterLuid), offsetof(DXGI_ADAPTER_DESC1, Flags));
    IDXGIFactory1* factory = nullptr;
    HRESULT hr = CreateDXGIFactory1(IID_PPV_ARGS(&factory));
    bool complete = false;
    if (SUCCEEDED(hr))
    {
        for (UINT index = 0; index < 256; ++index)
        {
            IDXGIAdapter1* adapter = nullptr;
            hr = factory->EnumAdapters1(index, &adapter);
            if (hr == DXGI_ERROR_NOT_FOUND) { complete = true; break; }
            if (FAILED(hr)) break;
            DXGI_ADAPTER_DESC1 desc{};
            hr = adapter->GetDesc1(&desc);
            adapter->Release();
            if (FAILED(hr)) break;
            std::printf("%s\"%s:%zu:%zu\"", index == 0 ? "" : ",",
                (desc.Flags & DXGI_ADAPTER_FLAG_SOFTWARE) != 0 ? "software" : "hardware",
                desc.DedicatedVideoMemory, desc.SharedSystemMemory);
        }
        factory->Release();
    }
    std::printf("],\"Complete\":%s}\n", complete ? "true" : "false");
    return 0;
}
