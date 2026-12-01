#include <cstring>
#include <limits>
#include <new>

#include "SDL_render.h"

#include "SdlStreamingTexture.h"
#include "components/debug/Debug.h"

namespace
{
	constexpr int BytesPerPixel = sizeof(uint32_t);
	constexpr Uint32 Format = SDL_PIXELFORMAT_RGBA32;
	int UiDirectLogBudget = 1;
	int UiStagedLogBudget = 8;
}

SdlStreamingTexture::~SdlStreamingTexture()
{
	this->reset();
}

bool SdlStreamingTexture::init(SDL_Renderer *renderer, int width, int height, bool uiTexture)
{
	this->reset();
	// The engine's packed byte spans take an int length.
	if ((width <= 0) || (height <= 0) || (width > ((std::numeric_limits<int>::max() / BytesPerPixel) / height)))
	{
		DebugLogErrorFormat("Invalid SDL streaming texture dimensions %dx%d.", width, height);
		return false;
	}

	this->texture = SDL_CreateTexture(renderer, Format, SDL_TEXTUREACCESS_STREAMING, width, height);
	if (this->texture == nullptr)
	{
		DebugLogErrorFormat("Couldn't create SDL streaming texture %dx%d (%s).", width, height, SDL_GetError());
		return false;
	}

	Uint32 format;
	int actualWidth, actualHeight;
	if (SDL_QueryTexture(this->texture, &format, nullptr, &actualWidth, &actualHeight) != 0)
	{
		DebugLogErrorFormat("Couldn't query SDL streaming texture %dx%d (%s).", width, height, SDL_GetError());
		this->reset();
		return false;
	}

	if ((format != Format) || (actualWidth != width) || (actualHeight != height))
	{
		DebugLogErrorFormat("Unexpected SDL streaming texture %dx%d format=%s (expected %dx%d format=%s).",
			actualWidth, actualHeight, SDL_GetPixelFormatName(format), width, height, SDL_GetPixelFormatName(Format));
		this->reset();
		return false;
	}

	if (uiTexture && (SDL_SetTextureBlendMode(this->texture, SDL_BLENDMODE_BLEND) != 0))
	{
		DebugLogErrorFormat("Couldn't set SDL streaming texture blend mode for %dx%d (%s).", width, height, SDL_GetError());
		this->reset();
		return false;
	}

	this->width = width;
	this->height = height;
	this->uiTexture = uiTexture;
	return true;
}

void SdlStreamingTexture::reset()
{
	if (this->texture != nullptr)
	{
		if (this->lockedPixels != nullptr)
		{
			SDL_UnlockTexture(this->texture);
		}

		SDL_DestroyTexture(this->texture);
		this->texture = nullptr;
	}

	this->stagingPixels.reset();
	this->lockedPixels = nullptr;
	this->lockedPitch = 0;
	this->lockedUsesStaging = false;
	this->width = 0;
	this->height = 0;
	this->uiTexture = false;
	this->loggedDirect = false;
	this->loggedStaged = false;
	this->reportedLockError = false;
}

SDL_Texture *SdlStreamingTexture::get() const
{
	return this->texture;
}

int SdlStreamingTexture::getWidth() const
{
	return this->width;
}

int SdlStreamingTexture::getHeight() const
{
	return this->height;
}

int SdlStreamingTexture::getByteCount() const
{
	return this->width * this->height * BytesPerPixel;
}

void SdlStreamingTexture::reportLockError(const char *reason, int pitch)
{
	if (!this->reportedLockError)
	{
		DebugLogErrorFormat("SDL %s texture %dx%d format=%s pitch=%d rowBytes=%d: %s.",
			this->uiTexture ? "UI" : "world", this->width, this->height, SDL_GetPixelFormatName(Format),
			pitch, this->width * BytesPerPixel, reason);
		this->reportedLockError = true;
	}
}

uint32_t *SdlStreamingTexture::lock()
{
	if (this->texture == nullptr)
	{
		return nullptr;
	}

	if (this->lockedPixels != nullptr)
	{
		this->reportLockError("already locked", this->lockedPitch);
		return nullptr;
	}

	void *pixels = nullptr;
	int pitch = 0;
	if (SDL_LockTexture(this->texture, nullptr, &pixels, &pitch) != 0)
	{
		this->reportLockError(SDL_GetError(), pitch);
		return nullptr;
	}

	const int rowBytes = this->width * BytesPerPixel;
	const auto maxOffset = std::numeric_limits<std::ptrdiff_t>::max();
	if ((pixels == nullptr) || (pitch < rowBytes) || ((this->height - 1) > ((maxOffset - rowBytes) / pitch)))
	{
		this->reportLockError("invalid locked layout", pitch);
		SDL_UnlockTexture(this->texture);
		return nullptr;
	}

	const bool useStaging = (pitch != rowBytes) || ((reinterpret_cast<std::uintptr_t>(pixels) % alignof(uint32_t)) != 0);
	if (useStaging && (this->stagingPixels == nullptr))
	{
		this->stagingPixels.reset(new (std::nothrow) uint32_t[this->width * this->height]());
		if (this->stagingPixels == nullptr)
		{
			this->reportLockError("couldn't allocate packed staging buffer", pitch);
			SDL_UnlockTexture(this->texture);
			return nullptr;
		}
	}

	bool &loggedLayout = useStaging ? this->loggedStaged : this->loggedDirect;
	int &uiLogBudget = useStaging ? UiStagedLogBudget : UiDirectLogBudget;
	if (!loggedLayout && (!this->uiTexture || (uiLogBudget > 0)))
	{
		DebugLogFormat("SDL %s texture %dx%d format=%s pitch=%d rowBytes=%d (%s).",
			this->uiTexture ? "UI" : "world", this->width, this->height, SDL_GetPixelFormatName(Format),
			pitch, rowBytes, useStaging ? "staged" : "direct");
		if (this->uiTexture)
		{
			uiLogBudget--;
		}

		loggedLayout = true;
	}

	this->reportedLockError = false;
	this->lockedPixels = static_cast<std::byte*>(pixels);
	this->lockedPitch = pitch;
	this->lockedUsesStaging = useStaging;
	return useStaging ? this->stagingPixels.get() : static_cast<uint32_t*>(pixels);
}

void SdlStreamingTexture::unlock()
{
	if (this->lockedPixels == nullptr)
	{
		return;
	}

	const int rowBytes = this->width * BytesPerPixel;
	if (this->lockedUsesStaging)
	{
		// SDL locks are write-only. Leave each row's padding alone.
		for (int y = 0; y < this->height; y++)
		{
			std::memcpy(this->lockedPixels + (static_cast<std::ptrdiff_t>(y) * this->lockedPitch),
				this->stagingPixels.get() + (y * this->width), rowBytes);
		}
	}

	SDL_UnlockTexture(this->texture);
	this->lockedPixels = nullptr;
	this->lockedPitch = 0;
	this->lockedUsesStaging = false;
}
