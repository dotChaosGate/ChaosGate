VSlot g_shaderPipeline;

HRESULT STDMETHODCALLTYPE HkShaderPatchCreatePipeline(ID3D12Device2* device, const D3D12_PIPELINE_STATE_STREAM_DESC* desc,
                                                      REFIID iid, void** out)
{
    return shaderpatch::CreateDx(reinterpret_cast<shaderpatch::CreatePipelineFn>(g_shaderPipeline.orig), device, desc,
                                 iid, out);
}

void InstallShaderPatchHook(ID3D12Device* device)
{
    if (!shaderpatch::DxWanted())
        return;
    ID3D12Device2* device2 = nullptr;
    if (FAILED(device->QueryInterface(IID_PPV_ARGS(&device2))))
        return;
    constexpr int createPipelineIndex = 47; // ID3D12Device2::CreatePipelineState
    auto** vtable = *reinterpret_cast<void***>(device2);
    Patch(g_shaderPipeline, "CreatePipelineState", &vtable[createPipelineIndex],
          reinterpret_cast<void*>(&HkShaderPatchCreatePipeline));
    device2->Release();
}

VSlot g_ultrawideViewport, g_ultrawideScissor, g_ultrawideClose;
using ViewportFn = void(STDMETHODCALLTYPE*)(ID3D12GraphicsCommandList*, UINT, const D3D12_VIEWPORT*);
using ScissorFn = void(STDMETHODCALLTYPE*)(ID3D12GraphicsCommandList*, UINT, const D3D12_RECT*);
using CloseListFn = HRESULT(STDMETHODCALLTYPE*)(ID3D12GraphicsCommandList*);

// The HUD render scale (1 to 8) when v is the HUD viewport, 512x448 times that scale; else 0.
int DxHudScale(const D3D12_VIEWPORT& v)
{
    return int(8 * hudlayout::HudUnit({v.TopLeftX, v.TopLeftY, v.Width, v.Height, v.MinDepth, v.MaxDepth}, false));
}

bool WideArmed() { return ultrawide::Enabled() && ultrawide::Armed(ultrawide::Dx); }

void STDMETHODCALLTYPE HkUltrawideViewports(ID3D12GraphicsCommandList* list, UINT count, const D3D12_VIEWPORT* viewports)
{
    const auto original = reinterpret_cast<ViewportFn>(g_ultrawideViewport.orig);
    if (ultrawide::Enabled() && count && viewports) {
        const int scale = count == 1 ? DxHudScale(viewports[0]) : 0;
        ultrawide::HudViewport(list, scale != 0, scale);
    }
    if (WideArmed()) {
        hudlayout::UltrawideViewportSet(list);
        return original(list, count, viewports);
    }
    if (count == 1 && viewports) {
        const D3D12_VIEWPORT& v = viewports[0];
        hudlayout::Viewport moved;
        const hudlayout::Viewport game{v.TopLeftX, v.TopLeftY, v.Width, v.Height, v.MinDepth, v.MaxDepth};
        if (hudlayout::OnViewport(list, game, hudlayout::HudUnit(game, false), moved)) {
            const D3D12_VIEWPORT out{moved.x, moved.y, moved.width, moved.height, moved.minDepth, moved.maxDepth};
            return original(list, 1, &out);
        }
    } else {
        hudlayout::Reset(list);
    }
    original(list, count, viewports);
}

HRESULT STDMETHODCALLTYPE HkUltrawideClose(ID3D12GraphicsCommandList* list)
{
    ultrawide::HudReset(list);
    hudlayout::Reset(list);
    return reinterpret_cast<CloseListFn>(g_ultrawideClose.orig)(list);
}

void STDMETHODCALLTYPE HkUltrawideScissors(ID3D12GraphicsCommandList* list, UINT count, const D3D12_RECT* rects)
{
    const auto original = reinterpret_cast<ScissorFn>(g_ultrawideScissor.orig);
    const auto setViewport = [list](const hudlayout::Viewport& v) {
        const D3D12_VIEWPORT viewport{v.x, v.y, v.width, v.height, v.minDepth, v.maxDepth};
        reinterpret_cast<ViewportFn>(g_ultrawideViewport.orig)(list, 1, &viewport);
    };
    if (count != 1 || !rects)
        return original(list, count, rects);
    const D3D12_RECT& r = rects[0];
    hudlayout::ScissorOut moved;
    if (!WideArmed()) {
        if (!hudlayout::OnScissor(list, r.left, r.top, r.right, r.bottom, moved))
            return original(list, count, rects);
        if (moved.setViewport)
            setViewport(moved.viewport);
        if (!moved.remap)
            return original(list, count, rects);
        const D3D12_RECT rect{moved.left, moved.top, moved.right, moved.bottom};
        return original(list, 1, &rect);
    }
    ultrawide::HudScissor hud{};
    ultrawide::Scissor(ultrawide::Dx, list, r.left, r.top, r.right, r.bottom, hud);
    // HUD layout moves groups from where ultrawide put them.
    const hudlayout::UltrawideIn uw{hud.setViewport, hud.remap, hud.left, hud.right};
    if (hud.scale != 8 || !hudlayout::OnUltrawideScissor(ultrawide::Dx, list, r.left, r.top, r.right, r.bottom, uw, 0, 3584, moved))
        moved = {};
    if (moved.setViewport)
        setViewport(moved.viewport);
    else if (hud.setViewport)
        setViewport({hud.viewportX, 0, 512.f * hud.scale, 448.f * hud.scale, 0, 1});
    D3D12_RECT rect = r;
    if (moved.remap) {
        rect = {moved.left, moved.top, moved.right, moved.bottom};
    } else if (hud.remap) {
        rect.left = hud.left;
        rect.right = hud.right;
    }
    original(list, 1, &rect);
}

// Ultrawide only with the pipeline hook: its HUD moves must not run on an unpatched world. HUD layout needs no shader.
void InstallUltrawideHudHook(ID3D12Device* device)
{
    const bool wide = ultrawide::Enabled() && g_shaderPipeline.active;
    if (!wide && !hudlayout::Enabled())
        return;
    if (g_ultrawideScissor.active)
        return;
    ID3D12CommandAllocator* allocator = nullptr;
    ID3D12GraphicsCommandList* list = nullptr;
    if (SUCCEEDED(device->CreateCommandAllocator(D3D12_COMMAND_LIST_TYPE_DIRECT, IID_PPV_ARGS(&allocator))) &&
        SUCCEEDED(device->CreateCommandList(0, D3D12_COMMAND_LIST_TYPE_DIRECT, allocator, nullptr, IID_PPV_ARGS(&list)))) {
        auto** vtable = *reinterpret_cast<void***>(list);
        constexpr int close = 9, viewports = 21, scissors = 22;
        if (Patch(g_ultrawideClose, "Close (ultrawide)", &vtable[close], reinterpret_cast<void*>(&HkUltrawideClose)) &&
            Patch(g_ultrawideViewport, "RSSetViewports", &vtable[viewports], reinterpret_cast<void*>(&HkUltrawideViewports)) &&
            Patch(g_ultrawideScissor, "RSSetScissorRects", &vtable[scissors], reinterpret_cast<void*>(&HkUltrawideScissors))) {
            if (wide)
                Log("ultrawide: DX12 HUD hooks installed");
            if (hudlayout::Enabled())
                hudlayout::HooksInstalled();
        } else {
            Unpatch(g_ultrawideScissor);
            Unpatch(g_ultrawideViewport);
            Unpatch(g_ultrawideClose);
            Log("ultrawide: DX12 HUD hooks unavailable; HUD left unchanged");
        }
        list->Release();
    }
    if (allocator)
        allocator->Release();
}
