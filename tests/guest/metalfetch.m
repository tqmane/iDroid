// SPDX-License-Identifier: GPL-3.0-or-later

// A fragment function that reads the attachment it draws into (framebuffer fetch), as Core
// Animation's do, checked pixel by pixel.
//   metalfetch [WIDTH HEIGHT [FORMAT [CELLS [ROUNDS [HEAP [THREE [SURFACE]]]]]]]
//       FORMAT  the target's MTLPixelFormat (115, RGBA16Float, Core Animation's; 80, BGRA8Unorm)
//       CELLS   the target is CELLS by CELLS cells; in each, one after another, a rectangle is
//               filled with a colour of its own and then drawn again by the function that
//               reads what is there and raises its red by a quarter
//       HEAP    1: the target is a heap's texture, as Core Animation's are
//       THREE   1: the pass has three colour attachments, as Core Animation's do: the target,
//               which it stores, and two it neither loads nor stores (Memoryless, RGBA16Float
//               and R32Float). One draw writes all three, then each cell's draws read all
//               three and write all three, a chain inside the pass
//       SURFACE 1: the target is a texture over an IOSurface, as Core Animation's framebuffer
//               is (BGRA8Unorm only)
//       SHORT   1: with THREE, the pass attaches the first two colours only, while the function
//               still reads all three, as Core Animation's folder backdrops are drawn
//       OVERLAP 1: each cell's reading draw is two triangles over each other in one draw, which
//               Metal runs in primitive order: the fetch reads what the earlier fragment of the
//               same draw wrote
//       PLAIN   1: the two scratch attachments are Private textures of their own, as Core
//               Animation's are, in place of Memoryless ones
//       MIXED   1: between the reading draws, draws of a pipeline that writes colour 0 alone, as
//               Core Animation's glass backgrounds do in the same pass
//       NOSEED  1: with THREE, nothing writes the two scratch attachments first: the reading
//               draws read what the pass does not load, as Core Animation's first draw does.
//               The seeding draw writes zeros, so the expected pixels do not change where an
//               unloaded attachment reads as zero (what an Apple GPU answers)
//       BLEND   1: the reading pipelines blend, as Core Animation's do where a layer's edge is
//               anti-aliased: colours 0 and 1 take the source plus the destination times one
//               minus the source's alpha, and the functions write an alpha of one, so what the
//               pass leaves does not change while the draw both blends and reads in place
// One render pass (cleared, stored), the scissor set for each draw. Then the target is copied
// to a texture the CPU reads. Prints the pixels that are not what Metal leaves; "done" where
// none is.
// Its shaders are metaltri's file's, carried in the binary.
#import <Foundation/Foundation.h>
#import <IOSurface/IOSurfaceRef.h>
#import <Metal/Metal.h>
#include <mach-o/getsect.h>
#include <mach-o/ldsyms.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fail(const char* what, NSError* error) {
  printf("metalfetch: %s%s%s\n", what, error ? ": " : "", error ? error.localizedDescription.UTF8String : "");
  return 1;
}

int main(int argc, char** argv) {
  @autoreleasepool {
    const NSUInteger width = argc > 2 ? atoi(argv[1]) : 512, height = argc > 2 ? atoi(argv[2]) : 512;
    const MTLPixelFormat format = argc > 3 ? (MTLPixelFormat)atoi(argv[3]) : MTLPixelFormatRGBA16Float;
    const int cells = argc > 4 ? atoi(argv[4]) : 4, rounds = argc > 5 ? atoi(argv[5]) : 3;
    const BOOL heaped = argc > 6 && atoi(argv[6]);
    const BOOL three = argc > 7 && atoi(argv[7]);
    const BOOL over_surface = argc > 8 && atoi(argv[8]);
    // SHORT: the pass attaches the first two colours only, while the function reads all three,
    // as Core Animation's folder backdrops are drawn.
    const BOOL short_pass = argc > 9 && atoi(argv[9]);
    // OVERLAP: the fetch is one draw of two triangles over each other, which Metal runs in
    // primitive order, the second reading what the first wrote.
    const BOOL overlap = argc > 10 && atoi(argv[10]);
    // PLAIN: the two scratch attachments are Private textures of their own, as Core Animation's
    // are, in place of Memoryless ones.
    const BOOL plain = argc > 11 && atoi(argv[11]);
    // MIXED: between the reading draws, draws of a pipeline that writes colour 0 alone, as Core
    // Animation's glass backgrounds do in the same pass.
    const BOOL mixed = argc > 12 && atoi(argv[12]);
    // NOSEED: no draw writes the two scratch attachments before the reading draws, so the first
    // read of each is of an attachment the pass does not load, as Core Animation's first draw
    // reads them. The seeding draw writes zeros, so what the test expects is the same where an
    // unloaded attachment reads as zero, which is what an Apple GPU answers.
    const BOOL noseed = argc > 13 && atoi(argv[13]);
    // BLEND: the reading pipelines blend while they read in place, as Core Animation's do at an
    // anti-aliased edge. The functions write an alpha of one, so one minus it is zero and what
    // the pass leaves is the source alone: the expected pixels do not change.
    const BOOL blended = argc > 14 && atoi(argv[14]);
    const BOOL half = format == MTLPixelFormatRGBA16Float;
    if (!half && format != MTLPixelFormatBGRA8Unorm) return fail("formats 115 and 80 only", nil);
    id<MTLDevice> device = MTLCreateSystemDefaultDevice();
    if (!device) return fail("no Metal device", nil);
    unsigned long size = 0;
    const uint8_t* lib = getsectiondata(&_mh_execute_header, "__DATA", "__metallib", &size);
    NSError* error = nil;
    id<MTLLibrary> library = lib && size
        ? [device newLibraryWithData:dispatch_data_create(lib, size, NULL, DISPATCH_DATA_DESTRUCTOR_DEFAULT) error:&error]
        : nil;
    if (!library) return fail("no library", error);
    id<MTLRenderPipelineState> (^pipeline)(NSString*) = ^id<MTLRenderPipelineState>(NSString* fragment) {
      MTLRenderPipelineDescriptor* d = [MTLRenderPipelineDescriptor new];
      const BOOL twice = overlap && [fragment hasPrefix:@"fetch"];
      d.vertexFunction = [library newFunctionWithName:twice ? @"whole_vertex_twice" : @"whole_vertex"];
      d.fragmentFunction = [library newFunctionWithName:fragment];
      d.colorAttachments[0].pixelFormat = format;
      if (three) {
        d.colorAttachments[1].pixelFormat = MTLPixelFormatRGBA16Float;
        if (!short_pass) d.colorAttachments[2].pixelFormat = MTLPixelFormatR32Float;
      }
      // The reading pipelines blend, where the mode asks: colour 2 is one channel, whose alpha
      // the blend factor would read undefined, so it stays unblended.
      const BOOL reading = [fragment hasPrefix:@"fetch"] || [fragment hasPrefix:@"carry"];
      for (int i = 0; blended && reading && i < (three ? 2 : 1); ++i) {
        d.colorAttachments[i].blendingEnabled = YES;
        d.colorAttachments[i].rgbBlendOperation = MTLBlendOperationAdd;
        d.colorAttachments[i].alphaBlendOperation = MTLBlendOperationAdd;
        d.colorAttachments[i].sourceRGBBlendFactor = MTLBlendFactorOne;
        d.colorAttachments[i].sourceAlphaBlendFactor = MTLBlendFactorOne;
        d.colorAttachments[i].destinationRGBBlendFactor = MTLBlendFactorOneMinusSourceAlpha;
        d.colorAttachments[i].destinationAlphaBlendFactor = MTLBlendFactorOneMinusSourceAlpha;
      }
      NSError* e = nil;
      id<MTLRenderPipelineState> p = [device newRenderPipelineStateWithDescriptor:d error:&e];
      if (!p) fail("no render pipeline", e);
      return p;
    };
    id<MTLRenderPipelineState> fill = pipeline(three ? @"seed_three" : @"tri_fragment_buffer");
    id<MTLRenderPipelineState> fetch =
        pipeline(three ? (short_pass ? @"carry_three_short" : @"carry_three") : @"fetch_fragment");
    // Writes colour 0 alone, in a pipeline of the pass's three formats.
    id<MTLRenderPipelineState> only0 = mixed ? pipeline(@"tri_fragment_buffer") : nil;
    if (!fill || !fetch || (mixed && !only0)) return 1;

    MTLTextureDescriptor* td = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:format width:width height:height mipmapped:NO];
    td.usage = MTLTextureUsageShaderRead | MTLTextureUsageRenderTarget;
    td.storageMode = MTLStorageModePrivate;
    id<MTLTexture> target = nil;
    if (over_surface) {
      if (half) return fail("a surface's texture is format 80", nil);
      NSDictionary* props = @{
        (id)kIOSurfaceWidth : @(width),
        (id)kIOSurfaceHeight : @(height),
        (id)kIOSurfaceBytesPerElement : @4,
        (id)kIOSurfacePixelFormat : @((uint32_t)'BGRA'),
      };
      IOSurfaceRef surface = IOSurfaceCreate((__bridge CFDictionaryRef)props);
      if (!surface) return fail("no IOSurface", nil);
      target = [device newTextureWithDescriptor:td iosurface:surface plane:0];
    } else if (heaped) {
      MTLSizeAndAlign sa = [device heapTextureSizeAndAlignWithDescriptor:td];
      MTLHeapDescriptor* hd = [MTLHeapDescriptor new];
      hd.storageMode = MTLStorageModePrivate;
      hd.size = sa.size * 2;
      id<MTLHeap> heap = [device newHeapWithDescriptor:hd];
      target = [heap newTextureWithDescriptor:td];
    } else {
      target = [device newTextureWithDescriptor:td];
    }
    td.usage = MTLTextureUsageShaderRead;
    td.storageMode = MTLStorageModeShared;
    id<MTLTexture> copy = [device newTextureWithDescriptor:td];
    if (!target || !copy) return fail("no texture", nil);
    // The two the pass neither loads nor stores, of Core Animation's formats.
    id<MTLTexture> scratch[2] = {nil, nil};
    if (three) {
      const MTLPixelFormat formats[2] = {MTLPixelFormatRGBA16Float, MTLPixelFormatR32Float};
      for (int i = 0; i < 2; ++i) {
        MTLTextureDescriptor* sd = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:formats[i]
                                                                                      width:width
                                                                                     height:height
                                                                                  mipmapped:NO];
        sd.usage = MTLTextureUsageRenderTarget;
        sd.storageMode = plain ? MTLStorageModePrivate : MTLStorageModeMemoryless;
        scratch[i] = [device newTextureWithDescriptor:sd];
        if (!scratch[i]) return fail("no memoryless texture", nil);
      }
    }
    const NSUInteger texel = half ? 8 : 4;
    uint8_t* pixels = malloc(width * height * texel);
    id<MTLBuffer> colours = [device newBufferWithLength:16 * cells * cells options:MTLResourceStorageModeShared];
    float* colour = colours.contents;
    if (three) memset(colour, 0, 16 * cells * cells);
    for (int i = 0; !three && i < cells * cells; ++i) {
      colour[i * 4] = 0.25f;                              // red: a half after the fetch
      colour[i * 4 + 1] = (float)(i % 4) * 0.25f;         // green
      colour[i * 4 + 2] = (float)(i / 4 % 4) * 0.25f;     // blue
      colour[i * 4 + 3] = 1;
    }
    id<MTLCommandQueue> queue = [device newCommandQueue];
    printf("metalfetch: %lux%lu, format %lu, %dx%d cells%s%s%s%s%s%s%s\n", (unsigned long)width,
           (unsigned long)height, (unsigned long)format, cells, cells,
           over_surface ? ", over a surface" : heaped ? ", in a heap" : "",
           three ? (short_pass ? ", three colours, two attached" : ", three attachments") : "",
           overlap ? ", overlapping triangles in one draw" : "",
           plain ? ", private scratch" : "", mixed ? ", mixed with colour-0 draws" : "",
           noseed ? ", nothing written first" : "", blended ? ", the reading draws blend" : "");
    int bad_total = 0;
    for (int round = 0; round < rounds; ++round) {
      id<MTLCommandBuffer> cb = [queue commandBuffer];
      MTLRenderPassDescriptor* rp = [MTLRenderPassDescriptor renderPassDescriptor];
      rp.colorAttachments[0].texture = target;
      rp.colorAttachments[0].loadAction = MTLLoadActionClear;
      rp.colorAttachments[0].clearColor = MTLClearColorMake(0, 0, 0, 1);
      rp.colorAttachments[0].storeAction = MTLStoreActionStore;
      for (int i = 0; three && i < (short_pass ? 1 : 2); ++i) {
        rp.colorAttachments[i + 1].texture = scratch[i];
        rp.colorAttachments[i + 1].loadAction = MTLLoadActionDontCare;
        rp.colorAttachments[i + 1].storeAction = MTLStoreActionDontCare;
      }
      id<MTLRenderCommandEncoder> re = [cb renderCommandEncoderWithDescriptor:rp];
      if (three && !noseed) {  // one draw over the whole target, which writes all three attachments
        [re setRenderPipelineState:fill];
        [re setFragmentBuffer:colours offset:0 atIndex:0];
        [re drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:3];
      }
      const NSUInteger cw = width / cells, ch = height / cells;
      for (int i = 0; i < cells * cells; ++i) {
        // The cell's middle: a margin of an eighth stays the clear colour.
        MTLScissorRect r = {(i % cells) * cw + cw / 8, (i / cells) * ch + ch / 8, cw - cw / 4, ch - ch / 4};
        [re setScissorRect:r];
        if (three) {  // the cell's own number of draws, each reading what the one before left
          for (int d = 0; d < 1 + i % 3; ++d) {
            if (mixed) {  // a draw that writes colour 0 alone, between the reading ones
              [re setRenderPipelineState:only0];
              [re setFragmentBuffer:colours offset:16 * i atIndex:0];
              [re drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:3];
            }
            [re setRenderPipelineState:fetch];
            [re drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:3];
          }
          continue;
        }
        [re setRenderPipelineState:fill];
        [re setFragmentBuffer:colours offset:16 * i atIndex:0];
        [re drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:3];
        [re setRenderPipelineState:fetch];
        [re drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:overlap ? 6 : 3];
      }
      [re endEncoding];
      id<MTLBlitCommandEncoder> be = [cb blitCommandEncoder];
      [be copyFromTexture:target sourceSlice:0 sourceLevel:0 sourceOrigin:MTLOriginMake(0, 0, 0)
               sourceSize:MTLSizeMake(width, height, 1) toTexture:copy destinationSlice:0 destinationLevel:0
        destinationOrigin:MTLOriginMake(0, 0, 0)];
      [be endEncoding];
      [cb commit];
      [cb waitUntilCompleted];
      if (cb.status != MTLCommandBufferStatusCompleted) return fail("the command buffer failed", cb.error);
      [copy getBytes:pixels bytesPerRow:width * texel fromRegion:MTLRegionMake2D(0, 0, width, height) mipmapLevel:0];
      int bad = 0, bad_inside = 0;
      for (NSUInteger y = 0; y < height; ++y) {
        for (NSUInteger x = 0; x < width; ++x) {
          const NSUInteger cx = x / cw, cy = y / ch;
          if (cx >= (NSUInteger)cells || cy >= (NSUInteger)cells) continue;
          const NSUInteger ix = x - cx * cw, iy = y - cy * ch;
          const BOOL inside = ix >= cw / 8 && ix < cw / 8 + cw - cw / 4 && iy >= ch / 8 && iy < ch / 8 + ch - ch / 4;
          const int i = (int)(cy * cells + cx);
          const int draws = 1 + i % 3;
          // Each fetch draw raises red by a quarter: twice where its two triangles overlap.
          const float red = overlap ? 0.75f : 0.5f;
          float want[4] = {inside ? red : 0, inside ? colour[i * 4 + 1] : 0, inside ? colour[i * 4 + 2] : 0, 1};
          if (three) {
            want[0] = inside ? draws * 0.125f : 0;
            want[1] = 0;
            want[2] = short_pass ? -1 : inside ? draws * 0.25f : 0;
            // The colour-0-only draws overwrite colour 0, so only colours 1 and 2 carry the
            // chain; colour 0 is what the last fetch wrote from them.
            if (mixed) want[0] = inside ? draws * 0.125f : 0;
          }
          float got[4];
          const uint8_t* p = pixels + (y * width + x) * texel;
          if (half) {
            for (int c = 0; c < 4; ++c) {
              uint16_t h;
              memcpy(&h, p + c * 2, 2);
              _Float16 f;
              memcpy(&f, &h, 2);
              got[c] = (float)f;
            }
          } else {
            got[0] = p[2] / 255.0f, got[1] = p[1] / 255.0f, got[2] = p[0] / 255.0f, got[3] = p[3] / 255.0f;
          }
          BOOL wrong = NO;
          // want[c] of -1: a channel the mode leaves undefined.
          for (int c = 0; c < 4; ++c)
            wrong |= want[c] >= 0 && !(got[c] > want[c] - 0.01f && got[c] < want[c] + 0.01f);
          if (!wrong) continue;
          if (inside) ++bad_inside;
          if (bad++ < 4)
            printf("metalfetch: round %d: pixel (%lu, %lu), %s cell %d: %.3f %.3f %.3f %.3f, expected %.3f %.3f %.3f %.3f\n",
                   round, (unsigned long)x, (unsigned long)y, inside ? "inside" : "beside", i, got[0], got[1], got[2],
                   got[3], want[0], want[1], want[2], want[3]);
        }
      }
      printf("metalfetch: round %d: %d of %lu pixels wrong (%d inside a cell's rectangle)\n", round, bad,
             (unsigned long)(width * height), bad_inside);
      bad_total += bad;
    }
    free(pixels);
    if (bad_total) return 1;
    printf("done\n");
    return 0;
  }
}
