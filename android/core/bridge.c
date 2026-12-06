#include <jni.h>
#include <stdlib.h>

extern char* MirageGoStart(int tunFd, char* linkOrJson, char* modeOverride);
extern void MirageGoStop(void);
extern char* MirageGoGetStatus(void);
extern char* MirageGoParseLink(char* linkOrJson);
extern char* MirageGoCheckIP(void);

static jstring go_str_to_jstring(JNIEnv* env, char* s) {
    if (s == NULL) {
        return (*env)->NewStringUTF(env, "");
    }
    jstring out = (*env)->NewStringUTF(env, s);
    free(s);
    return out;
}

JNIEXPORT jstring JNICALL
Java_com_mirage_vpn_MirageCore_nativeStart(
    JNIEnv* env,
    jclass clazz,
    jint tunFd,
    jstring linkOrJson,
    jstring modeOverride
) {
    const char* cLink = (*env)->GetStringUTFChars(env, linkOrJson, NULL);
    const char* cMode = (*env)->GetStringUTFChars(env, modeOverride, NULL);
    char* res = MirageGoStart((int)tunFd, (char*)cLink, (char*)cMode);
    (*env)->ReleaseStringUTFChars(env, linkOrJson, cLink);
    (*env)->ReleaseStringUTFChars(env, modeOverride, cMode);
    return go_str_to_jstring(env, res);
}

JNIEXPORT void JNICALL
Java_com_mirage_vpn_MirageCore_nativeStop(JNIEnv* env, jclass clazz) {
    MirageGoStop();
}

JNIEXPORT jstring JNICALL
Java_com_mirage_vpn_MirageCore_nativeGetStatus(JNIEnv* env, jclass clazz) {
    char* res = MirageGoGetStatus();
    return go_str_to_jstring(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_mirage_vpn_MirageCore_nativeParseLink(JNIEnv* env, jclass clazz, jstring linkOrJson) {
    const char* cLink = (*env)->GetStringUTFChars(env, linkOrJson, NULL);
    char* res = MirageGoParseLink((char*)cLink);
    (*env)->ReleaseStringUTFChars(env, linkOrJson, cLink);
    return go_str_to_jstring(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_mirage_vpn_MirageCore_nativeCheckIP(JNIEnv* env, jclass clazz) {
    char* res = MirageGoCheckIP();
    return go_str_to_jstring(env, res);
}
