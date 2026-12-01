#include <algorithm>

#include "SDL_render.h"

#include "RenderBackend.h"
#include "Renderer.h"
#include "SdlUiRenderer.h"
#include "../Math/Rect.h"
#include "../Utilities/Color.h"

#include "components/debug/Debug.h"

SdlUiRenderer::SdlUiRenderer()
{
	this->renderer = nullptr;
}

bool SdlUiRenderer::init(SDL_Window *window)
{
	this->renderer = SDL_GetRenderer(window);
	if (this->renderer == nullptr)
	{
		DebugLogError("Couldn't get SDL_Renderer from window.");
		return false;
	}

	return true;
}

void SdlUiRenderer::shutdown()
{
	this->texturePool.clear();
	this->renderer = nullptr;
}

RendererProfilerData2D SdlUiRenderer::getProfilerData() const
{
	RendererProfilerData2D profilerData;
	profilerData.drawCallCount = 0;
	profilerData.uiTextureCount = static_cast<int>(this->texturePool.values.size());
	for (const auto &texture : this->texturePool.values)
	{
		profilerData.uiTextureByteCount += texture->getByteCount();
	}

	return profilerData;
}

UiTextureID SdlUiRenderer::createTexture(int width, int height)
{
	auto texture = std::make_unique<SdlStreamingTexture>();
	if (!texture->init(this->renderer, width, height, true))
	{
		return -1;
	}

	uint32_t *texels = texture->lock();
	if (texels == nullptr)
	{
		return -1;
	}

	std::fill_n(texels, width * height, Colors::MagentaRGBA);
	texture->unlock();

	const UiTextureID textureID = this->texturePool.alloc();
	if (textureID < 0)
	{
		DebugLogErrorFormat("Couldn't allocate UI texture ID for %dx%d.", width, height);
		return -1;
	}

	this->texturePool.get(textureID) = std::move(texture);
	return textureID;
}

void SdlUiRenderer::freeTexture(UiTextureID textureID)
{
	auto *texture = this->texturePool.tryGet(textureID);
	if (texture == nullptr)
	{
		DebugLogWarningFormat("No SDL_Texture to free at ID %d.", textureID);
		return;
	}

	this->texturePool.free(textureID);
}

std::optional<Int2> SdlUiRenderer::tryGetTextureDims(UiTextureID textureID) const
{
	const auto *texture = this->texturePool.tryGet(textureID);
	if (texture == nullptr)
	{
		DebugLogWarningFormat("No SDL_Texture registered for ID %d.", textureID);
		return std::nullopt;
	}

	return Int2((*texture)->getWidth(), (*texture)->getHeight());
}

LockedTexture SdlUiRenderer::lockTexture(UiTextureID textureID)
{
	auto *texture = this->texturePool.tryGet(textureID);
	if (texture == nullptr)
	{
		DebugLogWarningFormat("No SDL_Texture to lock at ID %d.", textureID);
		return LockedTexture();
	}

	SdlStreamingTexture &streamingTexture = **texture;
	uint32_t *texels = streamingTexture.lock();
	if (texels == nullptr)
	{
		return LockedTexture();
	}

	const Span<std::byte> bytes(reinterpret_cast<std::byte*>(texels), streamingTexture.getByteCount());
	return LockedTexture(bytes, streamingTexture.getWidth(), streamingTexture.getHeight(), sizeof(*texels));
}

void SdlUiRenderer::unlockTexture(UiTextureID textureID)
{
	auto *texture = this->texturePool.tryGet(textureID);
	if (texture == nullptr)
	{
		DebugLogWarningFormat("No SDL_Texture to unlock at ID %d.", textureID);
		return;
	}

	(*texture)->unlock();
}

void SdlUiRenderer::draw(Span<const RenderElement2D> elements)
{
	for (const RenderElement2D &element : elements)
	{
		const Rect clipRect = element.clipRect;
		if (!clipRect.isEmpty())
		{
			const SDL_Rect sdlClipRect = clipRect.getSdlRect();
			SDL_RenderSetClipRect(this->renderer, &sdlClipRect);
		}

		SDL_Texture *texture = this->texturePool.get(element.id)->get();

		SDL_Rect rect;
		rect.x = element.rect.x;
		rect.y = element.rect.y;
		rect.w = element.rect.width;
		rect.h = element.rect.height;

		SDL_RenderCopy(this->renderer, texture, nullptr, &rect);

		if (!clipRect.isEmpty())
		{
			SDL_RenderSetClipRect(this->renderer, nullptr);
		}
	}
}
