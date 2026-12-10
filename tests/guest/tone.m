// SPDX-License-Identifier: GPL-3.0-or-later

// Plays a sine tone through the audio server, as an app would (an audio session, then
// AVAudioEngine's output unit): what comes out of the phone's speaker device.
//   tone [SECONDS_BEFORE [SECONDS [HZ]]]
// It has to be a process of a booted system (the audio server is one): started by launchd
// from a job in /Library/LaunchDaemons, not by scripts/run.sh.
#import <AVFAudio/AVFAudio.h>
#import <Foundation/Foundation.h>

int main(int argc, char** argv) {
  @autoreleasepool {
    double before = argc > 1 ? atof(argv[1]) : 0, seconds = argc > 2 ? atof(argv[2]) : 3, hz = argc > 3 ? atof(argv[3]) : 440;
    [NSThread sleepForTimeInterval:before];
    NSError* error = nil;
    AVAudioSession* session = [AVAudioSession sharedInstance];
    BOOL ok = [session setCategory:AVAudioSessionCategoryPlayback error:&error];
    fprintf(stderr, "tone: category %s %s\n", ok ? "set" : "FAILED", error ? error.description.UTF8String : "");
    error = nil;
    ok = [session setActive:YES error:&error];
    fprintf(stderr, "tone: session %s %s\n", ok ? "active" : "FAILED", error ? error.description.UTF8String : "");
    fprintf(stderr, "tone: route %s\n", session.currentRoute.description.UTF8String);

    AVAudioEngine* engine = [AVAudioEngine new];
    AVAudioFormat* format = [[AVAudioFormat alloc] initStandardFormatWithSampleRate:48000 channels:2];
    __block double phase = 0;
    __block uint64_t rendered = 0;
    const double step = 2 * M_PI * hz / 48000;
    AVAudioSourceNode* source = [[AVAudioSourceNode alloc]
        initWithFormat:format
           renderBlock:^OSStatus(BOOL* silence, const AudioTimeStamp* when, AVAudioFrameCount frames, AudioBufferList* out) {
             for (AVAudioFrameCount i = 0; i < frames; ++i) {
               float v = 0.25f * sinf((float)phase);
               phase += step;
               if (phase > 2 * M_PI) phase -= 2 * M_PI;
               for (UInt32 b = 0; b < out->mNumberBuffers; ++b) ((float*)out->mBuffers[b].mData)[i] = v;
             }
             rendered += frames;
             return noErr;
           }];
    [engine attachNode:source];
    [engine connect:source to:engine.mainMixerNode format:format];
    error = nil;
    ok = [engine startAndReturnError:&error];
    fprintf(stderr, "tone: engine %s %s; output %s\n", ok ? "started" : "FAILED", error ? error.description.UTF8String : "",
            [engine.outputNode outputFormatForBus:0].description.UTF8String);
    [NSThread sleepForTimeInterval:seconds];
    [engine stop];
    fprintf(stderr, "tone: %llu frames rendered\n", rendered);
    fprintf(stderr, ok && rendered ? "done\n" : "FAILED\n");
  }
  return 0;
}
