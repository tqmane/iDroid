// SPDX-License-Identifier: GPL-3.0-or-later

// How long one of Core Animation's own compute kernels takes on the GPU, by itself: the
// kernel is taken from QuartzCore's shader library in the root, given textures of a size and
// format and zeroed buffers for whatever else it asks, and dispatched as the compositor
// dispatches it (32 x 32 threads a group over the whole texture).
//   metalblur [KERNEL [WIDTH HEIGHT [FORMAT [GROUP [ROUNDS [UNIFORMS [WHAT]]]]]]]
//       KERNEL  narrow_blur_7_compute (default)       FORMAT  an MTLPixelFormat's number (115:
//       RGBA16Float, the default; 80 BGRA8Unorm; 554 BGR10_XR)      GROUP  the group's side (32)
//       UNIFORMS  the words of the kernel's first buffer as gpu-host --trace prints the
//       compositor's ("uniforms of KERNEL at index 0:"): floats, #N for a small integer
//       WHAT  kernel (default): the kernel alone, one dispatch a command buffer. frame: as the
//       compositor's frame has it: a render pass into the texture (loaded, stored, a
//       triangle), the kernel out of it into a second and back, a render pass into it again,
//       and one into a screen-sized 8-bit target. passes: the frame without its kernels.
//       kernels: the frame without its passes (the first round's fills the texture).
// Prints the kernel's arguments, then the GPU's time for each dispatch (the first are a GPU
// asleep, and a clock that has yet to rise) and "done".
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include <mach-o/getsect.h>
#include <mach-o/ldsyms.h>
#include <mach/mach_time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fail(const char* what, NSError* error) {
  printf("metalblur: %s%s%s\n", what, error ? ": " : "", error ? error.localizedDescription.UTF8String : "");
  return 1;
}

int main(int argc, char** argv) {
  @autoreleasepool {
    NSString* kernel = argc > 1 ? @(argv[1]) : @"narrow_blur_7_compute";
    NSUInteger width = argc > 3 ? strtoul(argv[2], NULL, 0) : 1216, height = argc > 3 ? strtoul(argv[3], NULL, 0) : 2560;
    MTLPixelFormat format = argc > 4 ? (MTLPixelFormat)strtoul(argv[4], NULL, 0) : MTLPixelFormatRGBA16Float;
    NSUInteger side = argc > 5 ? strtoul(argv[5], NULL, 0) : 32;
    int rounds = argc > 6 ? atoi(argv[6]) : 40;
    id<MTLDevice> device = MTLCreateSystemDefaultDevice();
    if (!device) return fail("no Metal device", nil);
    NSError* error = nil;
    NSURL* url = [NSURL fileURLWithPath:@"/System/Library/Frameworks/QuartzCore.framework/default.metallib"];
    id<MTLLibrary> library = [device newLibraryWithURL:url error:&error];
    if (!library) return fail("no library", error);
    id<MTLFunction> function = [library newFunctionWithName:kernel];
    if (!function) return fail("no such kernel", nil);
    MTLComputePipelineReflection* reflection = nil;
    id<MTLComputePipelineState> pipeline =
        [device newComputePipelineStateWithFunction:function
                                            options:MTLPipelineOptionArgumentInfo | MTLPipelineOptionBufferTypeInfo
                                         reflection:&reflection
                                              error:&error];
    if (!pipeline) return fail("no pipeline", error);
    printf("metalblur: %s on %lu x %lu, format %lu, groups of %lu x %lu (the pipeline's: up to %lu threads a group, width %lu)\n",
           kernel.UTF8String, (unsigned long)width, (unsigned long)height, (unsigned long)format, (unsigned long)side,
           (unsigned long)side, (unsigned long)pipeline.maxTotalThreadsPerThreadgroup,
           (unsigned long)pipeline.threadExecutionWidth);

    MTLTextureDescriptor* d = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:format width:width height:height mipmapped:NO];
    d.usage = MTLTextureUsageShaderRead | MTLTextureUsageShaderWrite | MTLTextureUsageRenderTarget;
    d.storageMode = MTLStorageModePrivate;
    id<MTLTexture> source = [device newTextureWithDescriptor:d], target = [device newTextureWithDescriptor:d];
    if (!source || !target) return fail("no texture", nil);
    id<MTLSamplerState> sampler = [device newSamplerStateWithDescriptor:({
      MTLSamplerDescriptor* s = [MTLSamplerDescriptor new];
      s.minFilter = s.magFilter = MTLSamplerMinMagFilterLinear;
      s;
    })];
    NSMutableDictionary<NSNumber*, id<MTLBuffer>>* buffers = [NSMutableDictionary new];
    for (MTLArgument* a in reflection.arguments) {
      const char* type = a.type == MTLArgumentTypeBuffer ? "buffer" : a.type == MTLArgumentTypeTexture ? "texture" :
                         a.type == MTLArgumentTypeSampler ? "sampler" : a.type == MTLArgumentTypeThreadgroupMemory ? "threadgroup memory" : "other";
      printf("metalblur:   %s %lu \"%s\"%s", type, (unsigned long)a.index, a.name.UTF8String, a.active ? "" : " (unused)");
      if (a.type == MTLArgumentTypeBuffer) {
        printf(": %lu bytes", (unsigned long)a.bufferDataSize);
        id<MTLBuffer> b = [device newBufferWithLength:MAX(a.bufferDataSize, 4096) options:MTLResourceStorageModeShared];
        if (a.index == 0 && argc > 7) {
          uint32_t* words = b.contents;
          char* text = strdup(argv[7]);
          int n = 0;
          for (char* t = strtok(text, " "); t && n < 1024; t = strtok(NULL, " ")) {
            if (t[0] == '#') words[n++] = (uint32_t)strtoul(t + 1, NULL, 0);
            else { float f = strtof(t, NULL); memcpy(&words[n++], &f, 4); }
          }
          printf(" (%d words given)", n);
        }
        buffers[@(a.index)] = b;
      } else if (a.type == MTLArgumentTypeTexture) {
        printf(": type %lu, data %lu, %s", (unsigned long)a.textureType, (unsigned long)a.textureDataType,
               a.access == MTLArgumentAccessReadOnly ? "read" : a.access == MTLArgumentAccessWriteOnly ? "write" : "read and write");
      } else if (a.type == MTLArgumentTypeThreadgroupMemory) {
        printf(": %lu bytes", (unsigned long)a.threadgroupMemoryDataSize);
      }
      printf("\n");
    }

    const char* what = argc > 8 ? argv[8] : "kernel";
    const BOOL frame = !strcmp(what, "frame"), passes = !strcmp(what, "passes"), kernels = !strcmp(what, "kernels");
    // The render passes' triangle (metaltri's shaders, carried in the binary).
    unsigned long lib_size = 0;
    const uint8_t* lib = getsectiondata(&_mh_execute_header, "__DATA", "__metallib", &lib_size);
    id<MTLLibrary> own = nil;
    if (lib && lib_size)
      own = [device newLibraryWithData:dispatch_data_create(lib, lib_size, NULL, DISPATCH_DATA_DESTRUCTOR_DEFAULT) error:&error];
    if (!own) return fail("no library of the program's own", error);
    id<MTLRenderPipelineState> (^triangle)(MTLPixelFormat) = ^id<MTLRenderPipelineState>(MTLPixelFormat f) {
      MTLRenderPipelineDescriptor* r = [MTLRenderPipelineDescriptor new];
      r.vertexFunction = [own newFunctionWithName:@"tri_vertex_own"];
      r.fragmentFunction = [own newFunctionWithName:@"tri_fragment_own"];
      r.colorAttachments[0].pixelFormat = f;
      return [device newRenderPipelineStateWithDescriptor:r error:NULL];
    };
    id<MTLRenderPipelineState> into_texture = triangle(format), into_screen = triangle(MTLPixelFormatBGRA8Unorm);
    if (!into_texture || !into_screen) return fail("no render pipeline", nil);
    MTLTextureDescriptor* sd = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm width:1170 height:2532 mipmapped:NO];
    sd.usage = MTLTextureUsageShaderRead | MTLTextureUsageRenderTarget;
    sd.storageMode = MTLStorageModePrivate;
    id<MTLTexture> screen = [device newTextureWithDescriptor:sd];
    void (^pass)(id<MTLCommandBuffer>, id<MTLTexture>, id<MTLRenderPipelineState>, BOOL) =
        ^(id<MTLCommandBuffer> cb, id<MTLTexture> t, id<MTLRenderPipelineState> p, BOOL clear) {
          MTLRenderPassDescriptor* rp = [MTLRenderPassDescriptor renderPassDescriptor];
          rp.colorAttachments[0].texture = t;
          rp.colorAttachments[0].loadAction = clear ? MTLLoadActionClear : MTLLoadActionLoad;
          rp.colorAttachments[0].clearColor = MTLClearColorMake(0.5, 0.5, 0.5, 1);
          rp.colorAttachments[0].storeAction = MTLStoreActionStore;
          id<MTLRenderCommandEncoder> re = [cb renderCommandEncoderWithDescriptor:rp];
          [re setRenderPipelineState:p];
          [re drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:3];
          [re endEncoding];
        };
    void (^run)(id<MTLCommandBuffer>, id<MTLTexture>, id<MTLTexture>) = ^(id<MTLCommandBuffer> cb, id<MTLTexture> from, id<MTLTexture> to) {
      id<MTLComputeCommandEncoder> ce = [cb computeCommandEncoder];
      [ce setComputePipelineState:pipeline];
      for (MTLArgument* a in reflection.arguments) {
        if (a.type == MTLArgumentTypeBuffer) [ce setBuffer:buffers[@(a.index)] offset:0 atIndex:a.index];
        else if (a.type == MTLArgumentTypeTexture) [ce setTexture:a.access == MTLArgumentAccessReadOnly ? from : to atIndex:a.index];
        else if (a.type == MTLArgumentTypeSampler) [ce setSamplerState:sampler atIndex:a.index];
        else if (a.type == MTLArgumentTypeThreadgroupMemory)
          [ce setThreadgroupMemoryLength:(a.threadgroupMemoryDataSize + 15) & ~15ul atIndex:a.index];
      }
      [ce setImageblockWidth:side height:side];
      [ce dispatchThreadgroups:MTLSizeMake((width + side - 1) / side, (height + side - 1) / side, 1)
         threadsPerThreadgroup:MTLSizeMake(side, side, 1)];
      [ce endEncoding];
    };
    mach_timebase_info_data_t tb;
    mach_timebase_info(&tb);
    id<MTLCommandQueue> queue = [device newCommandQueue];
    if (frame || passes || kernels) {
      double wall_total = 0, gpu_total = 0;
      printf("metalblur: %s: wall ms/the GPU's ms:", what);
      for (int round = 0; round < rounds; ++round) {
        id<MTLCommandBuffer> cb = [queue commandBuffer];
        if (!kernels || round == 0) pass(cb, source, into_texture, round == 0);
        if (frame || kernels) run(cb, source, target), run(cb, target, source);
        if (!kernels) {
          pass(cb, source, into_texture, NO);
          pass(cb, screen, into_screen, round == 0);
        }
        const uint64_t t0 = mach_absolute_time();
        [cb commit];
        [cb waitUntilCompleted];
        const double wall = (double)(mach_absolute_time() - t0) * tb.numer / tb.denom / 1e6;
        if (cb.status != MTLCommandBufferStatusCompleted) return fail("the command buffer failed", cb.error);
        const double ms = (cb.GPUEndTime - cb.GPUStartTime) * 1000;
        printf(" %.1f/%.1f", wall, ms);
        if (round >= rounds / 2) wall_total += wall, gpu_total += ms;
      }
      printf("\nmetalblur: the later half: %.1f ms each by the wall, %.1f by the GPU\ndone\n",
             wall_total / (rounds - rounds / 2), gpu_total / (rounds - rounds / 2));
      return 0;
    }
    double total = 0, least = 1e9;
    for (int round = 0; round < rounds; ++round) {
      id<MTLCommandBuffer> cb = [queue commandBuffer];
      id<MTLComputeCommandEncoder> ce = [cb computeCommandEncoder];
      [ce setComputePipelineState:pipeline];
      for (MTLArgument* a in reflection.arguments) {
        if (a.type == MTLArgumentTypeBuffer) [ce setBuffer:buffers[@(a.index)] offset:0 atIndex:a.index];
        else if (a.type == MTLArgumentTypeTexture)
          [ce setTexture:a.access == MTLArgumentAccessReadOnly ? source : target atIndex:a.index];
        else if (a.type == MTLArgumentTypeSampler) [ce setSamplerState:sampler atIndex:a.index];
        else if (a.type == MTLArgumentTypeThreadgroupMemory)
          [ce setThreadgroupMemoryLength:(a.threadgroupMemoryDataSize + 15) & ~15ul atIndex:a.index];
      }
      [ce setImageblockWidth:side height:side];
      [ce dispatchThreadgroups:MTLSizeMake((width + side - 1) / side, (height + side - 1) / side, 1)
         threadsPerThreadgroup:MTLSizeMake(side, side, 1)];
      [ce endEncoding];
      [cb commit];
      [cb waitUntilCompleted];
      if (cb.status != MTLCommandBufferStatusCompleted) return fail("the command buffer failed", cb.error);
      const double ms = (cb.GPUEndTime - cb.GPUStartTime) * 1000;
      printf("%s%.1f", round ? " " : "metalblur: the GPU's ms: ", ms);
      if (round >= rounds / 2) {
        total += ms;
        if (ms < least) least = ms;
      }
    }
    printf("\nmetalblur: the later half: %.1f ms each, least %.1f\ndone\n", total / (rounds - rounds / 2), least);
  }
  return 0;
}
