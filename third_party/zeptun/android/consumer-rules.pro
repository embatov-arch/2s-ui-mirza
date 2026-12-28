-keep interface dev.zeptun.ZeptunOwner { *; }
-keepclassmembers class * implements dev.zeptun.ZeptunOwner {
    public int zeptunJudgeOwner(int,byte[],int,byte[],int);
}
