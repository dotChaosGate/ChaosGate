#pragma once

#include <array>
#include <cstdint>
#include <cstring>
#include <memory>
#include <vector>

namespace cg::texswap::core {

constexpr uint64_t kMenuAtlasHash = 0x07a96b822b7f00c6ull;
constexpr uint32_t kMenuAtlasSide = 256, kMenuFeatherScale = 4;
constexpr uint32_t kMenuFeatherAtlasSide = kMenuAtlasSide * kMenuFeatherScale;

inline std::shared_ptr<const std::vector<uint8_t>> ComposeMenuFeather(const std::vector<uint8_t>& theme)
{
    constexpr uint32_t side = kMenuFeatherAtlasSide;
    constexpr uint32_t spriteSide = 64, spriteX = 160 * 4, spriteY = (256 - 48 - 16) * 4;
    // The pack and TextureSwap use bottom-up RGBA. Keep every other menu cell's native colours.
    static constexpr std::array<uint8_t, spriteSide * spriteSide * 4> sprite = {
#embed "menu_feather.rgba"
    };
    auto output = std::make_shared<std::vector<uint8_t>>(side * side * 4);
    for (uint32_t y = 0; y < kMenuAtlasSide; ++y) {
        uint8_t* row = output->data() + y * kMenuFeatherScale * side * 4;
        for (uint32_t x = 0; x < kMenuAtlasSide; ++x) {
            const uint8_t* px = theme.data() + (y * kMenuAtlasSide + x) * 4;
            for (uint32_t i = 0; i < kMenuFeatherScale; ++i)
                std::memcpy(row + (x * kMenuFeatherScale + i) * 4, px, 4);
        }
        for (uint32_t i = 1; i < kMenuFeatherScale; ++i)
            std::memcpy(row + i * side * 4, row, side * 4);
    }
    for (uint32_t y = 0; y < spriteSide; ++y)
        std::memcpy(output->data() + ((spriteY + y) * side + spriteX) * 4,
                    sprite.data() + y * spriteSide * 4, spriteSide * 4);
    return output;
}

} // namespace cg::texswap::core
