#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>

struct SDL_Renderer;
struct SDL_Texture;

// Offers full-texture, write-only locks with tightly packed RGBA32 pixels.
class SdlStreamingTexture
{
private:
	SDL_Texture *texture = nullptr;
	std::unique_ptr<uint32_t[]> stagingPixels;
	std::byte *lockedPixels = nullptr;
	int lockedPitch = 0;
	bool lockedUsesStaging = false;
	int width = 0;
	int height = 0;
	bool uiTexture = false;
	bool loggedDirect = false;
	bool loggedStaged = false;
	bool reportedLockError = false;

	void reportLockError(const char *reason, int pitch);
public:
	SdlStreamingTexture() = default;
	~SdlStreamingTexture();
	SdlStreamingTexture(const SdlStreamingTexture &) = delete;
	SdlStreamingTexture &operator=(const SdlStreamingTexture &) = delete;

	bool init(SDL_Renderer *renderer, int width, int height, bool uiTexture);
	void reset();
	SDL_Texture *get() const;
	int getWidth() const;
	int getHeight() const;
	int getByteCount() const;

	uint32_t *lock();
	void unlock();
};
