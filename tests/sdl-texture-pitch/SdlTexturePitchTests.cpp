#include <algorithm>
#include <array>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

#include "SDL_render.h"

#include "OpenTESArena/src/Rendering/SdlStreamingTexture.h"
#include "components/debug/Debug.h"

namespace
{
	constexpr int PixelBytes = 4;
	constexpr int GuardBytes = 16;
	constexpr std::byte Canary { 0xA7 };

	void check(bool ok, const char *expression, int line)
	{
		if (!ok)
		{
			std::cerr << "Line " << line << ": " << expression << '\n';
			std::exit(EXIT_FAILURE);
		}
	}

	struct LockLayout
	{
		int pitch;
		int offset = 0;
		bool nullPixels = false;
		bool lockFails = false;
	};

	LockLayout nextLayout;
	bool failCreate = false;
	bool failQuery = false;
	bool failBlend = false;
	bool badFormat = false;
	int liveTextures = 0;
	int activeLocks = 0;
}

#define CHECK(expression) check((expression), #expression, __LINE__)

struct SDL_Texture
{
	Uint32 format;
	int width;
	int height;
	LockLayout layout;
	SDL_BlendMode blendMode = SDL_BLENDMODE_NONE;
	bool locked = false;
	std::vector<uint32_t> storage;

	std::byte *bytes()
	{
		return reinterpret_cast<std::byte*>(storage.data());
	}

	std::byte *pixels()
	{
		return this->bytes() + GuardBytes + layout.offset;
	}
};

extern "C"
{
	SDL_Texture *SDLCALL SDL_CreateTexture(SDL_Renderer *, Uint32 format, int access, int width, int height)
	{
		CHECK(access == SDL_TEXTUREACCESS_STREAMING);
		if (failCreate)
		{
			return nullptr;
		}

		auto *texture = new SDL_Texture { format, width, height, nextLayout, SDL_BLENDMODE_NONE, false, {} };
		const int storageBytes = (2 * GuardBytes) + nextLayout.offset + (height * std::max(nextLayout.pitch, width * PixelBytes));
		texture->storage.resize((storageBytes + PixelBytes - 1) / PixelBytes);
		std::fill_n(texture->bytes(), texture->storage.size() * PixelBytes, Canary);
		liveTextures++;
		return texture;
	}

	int SDLCALL SDL_QueryTexture(SDL_Texture *texture, Uint32 *format, int *, int *width, int *height)
	{
		*format = badFormat ? static_cast<Uint32>(SDL_PIXELFORMAT_RGB565) : texture->format;
		*width = texture->width;
		*height = texture->height;
		return failQuery ? -1 : 0;
	}

	int SDLCALL SDL_SetTextureBlendMode(SDL_Texture *texture, SDL_BlendMode blendMode)
	{
		texture->blendMode = blendMode;
		return failBlend ? -1 : 0;
	}

	int SDLCALL SDL_LockTexture(SDL_Texture *texture, const SDL_Rect *rect, void **pixels, int *pitch)
	{
		CHECK(rect == nullptr);
		CHECK(!texture->locked);
		if (texture->layout.lockFails)
		{
			return -1;
		}

		texture->locked = true;
		activeLocks++;
		*pixels = texture->layout.nullPixels ? nullptr : texture->pixels();
		*pitch = texture->layout.pitch;
		return 0;
	}

	void SDLCALL SDL_UnlockTexture(SDL_Texture *texture)
	{
		CHECK(texture->locked);
		texture->locked = false;
		activeLocks--;
	}

	void SDLCALL SDL_DestroyTexture(SDL_Texture *texture)
	{
		CHECK(!texture->locked);
		delete texture;
		liveTextures--;
	}

	const char *SDLCALL SDL_GetError()
	{
		return "synthetic SDL error";
	}

	const char *SDLCALL SDL_GetPixelFormatName(Uint32 format)
	{
		return format == SDL_PIXELFORMAT_RGBA32 ? "RGBA32" : "other";
	}
}

namespace Debug
{
	std::string makeOutputString(const char *, int, const char *prefix, const std::string &message)
	{
		return prefix + message;
	}

	void write(const char *message)
	{
		std::cout << message << '\n';
	}

	void showErrorMessageBox(const char *)
	{
	}

	[[noreturn]] void exitApplication()
	{
		std::exit(EXIT_FAILURE);
	}
}

namespace
{
	using Rgba = std::array<uint8_t, PixelBytes>;

	Rgba framePixel(int x, int y, int frame)
	{
		constexpr uint8_t Alpha[] = { 0, 127, 255 };
		return {
			static_cast<uint8_t>((x * 19) + frame), static_cast<uint8_t>((y * 37) + 1),
			static_cast<uint8_t>((y * 11) + (x * 7)), Alpha[(x + y + frame) % 3]
		};
	}

	// Simulates the software renderer's packed output with distinct rows.
	void renderFrame(SdlStreamingTexture &texture, int frame)
	{
		uint32_t *pixels = texture.lock();
		CHECK(pixels != nullptr);
		CHECK((reinterpret_cast<std::uintptr_t>(pixels) % alignof(uint32_t)) == 0);
		const bool direct = (texture.get()->layout.pitch == texture.getWidth() * PixelBytes) &&
			(texture.get()->layout.offset == 0);
		CHECK((static_cast<void*>(pixels) == texture.get()->pixels()) == direct);
		for (int y = 0; y < texture.getHeight(); y++)
		{
			for (int x = 0; x < texture.getWidth(); x++)
			{
				const Rgba rgba = framePixel(x, y, frame);
				std::memcpy(&pixels[(y * texture.getWidth()) + x], rgba.data(), PixelBytes);
			}
		}

		texture.unlock();
	}

	void checkFrame(SdlStreamingTexture &texture, int frame)
	{
		SDL_Texture *sdl = texture.get();
		std::vector<std::byte> expected(sdl->storage.size() * PixelBytes, Canary);
		for (int y = 0; y < sdl->height; y++)
		{
			for (int x = 0; x < sdl->width; x++)
			{
				const Rgba rgba = framePixel(x, y, frame);
				const int at = GuardBytes + sdl->layout.offset + (y * sdl->layout.pitch) + (x * PixelBytes);
				std::memcpy(expected.data() + at, rgba.data(), PixelBytes);
			}
		}

		CHECK(std::equal(expected.begin(), expected.end(), sdl->bytes()));
		CHECK(activeLocks == 0);
	}

	void testLayout(int width, int height, LockLayout layout, bool ui)
	{
		SdlStreamingTexture texture;
		nextLayout = layout;
		CHECK(texture.init(nullptr, width, height, ui));
		CHECK(texture.getByteCount() == width * height * PixelBytes);
		CHECK(texture.get()->blendMode == (ui ? SDL_BLENDMODE_BLEND : SDL_BLENDMODE_NONE));
		renderFrame(texture, 0);
		checkFrame(texture, 0);
		renderFrame(texture, 1);
		checkFrame(texture, 1);
	}

	void testResize()
	{
		SdlStreamingTexture texture;
		nextLayout = { 16 };
		CHECK(texture.init(nullptr, 3, 5, false));
		renderFrame(texture, 0);
		checkFrame(texture, 0);

		nextLayout = { 29 };
		CHECK(texture.init(nullptr, 7, 4, false));
		CHECK(liveTextures == 1);
		renderFrame(texture, 2);
		checkFrame(texture, 2);

		nextLayout = { 4 };
		CHECK(texture.init(nullptr, 1, 1, false));
		renderFrame(texture, 3);
		checkFrame(texture, 3);

		CHECK(texture.lock() != nullptr);
		CHECK(texture.lock() == nullptr);
		texture.reset();
		CHECK(liveTextures == 0);
		CHECK(activeLocks == 0);
	}

	void testFailures()
	{
		SdlStreamingTexture texture;
		CHECK(!texture.init(nullptr, 0, 2, false));
		CHECK(!texture.init(nullptr, std::numeric_limits<int>::max(), 2, true));
		CHECK(liveTextures == 0);

		nextLayout = { 16 };
		failCreate = true;
		CHECK(!texture.init(nullptr, 3, 2, true));
		failCreate = false;
		failQuery = true;
		CHECK(!texture.init(nullptr, 3, 2, true));
		failQuery = false;
		badFormat = true;
		CHECK(!texture.init(nullptr, 3, 2, true));
		badFormat = false;
		failBlend = true;
		CHECK(!texture.init(nullptr, 3, 2, true));
		failBlend = false;
		CHECK(liveTextures == 0);

		for (const LockLayout layout : { LockLayout { 11 }, LockLayout { -1 },
			LockLayout { 16, 0, true }, LockLayout { 16, 0, false, true } })
		{
			nextLayout = layout;
			CHECK(texture.init(nullptr, 3, 2, true));
			CHECK(texture.lock() == nullptr);
			CHECK(activeLocks == 0);
			CHECK(std::all_of(texture.get()->bytes(), texture.get()->bytes() + (texture.get()->storage.size() * PixelBytes),
				[](std::byte value) { return value == Canary; }));
			texture.unlock();
		}

		texture.reset();
		CHECK(liveTextures == 0);
	}
}

int main()
{
	testLayout(4, 3, { 16 }, true);
	std::cout << "PASS: packed UI RGBA and alpha\n";
	testLayout(3, 5, { 16 }, true);
	testLayout(5, 6, { 25 }, true);
	testLayout(3, 2, { 12, 1 }, true);
	std::cout << "PASS: padded, odd and unaligned UI with untouched canaries\n";
	testLayout(7, 5, { 28 }, false);
	testLayout(7, 5, { 64 }, false);
	std::cout << "PASS: packed and padded world frames\n";
	testResize();
	std::cout << "PASS: repeated writes, resize, reset and lock lifetime\n";
	testFailures();
	std::cout << "PASS: invalid dimensions, format, pitch and lock cleanup\n";
	CHECK(liveTextures == 0);
	CHECK(activeLocks == 0);
	return EXIT_SUCCESS;
}
