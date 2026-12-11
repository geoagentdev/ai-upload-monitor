using AiUploadMonitor.Collector;
using AiUploadMonitor.Core;

namespace AiUploadMonitor.Tests;

public sealed class FileEventTests
{
    private static readonly DateTime Start = new(2026, 12, 8, 0, 0, 0, DateTimeKind.Utc);
    private const int Tool = 1_001_001;
    private const int Noise = 1_001_002;

    private static DateTime At(int milliseconds) => Start.AddMilliseconds(milliseconds);

    private static EventRecord[] Capture(Action<EtwCollector> enqueue)
    {
        var output = Directory.CreateDirectory(Path.Combine(AppContext.BaseDirectory, Guid.NewGuid().ToString("N")));
        try
        {
            var options = Options.Parse(["--out", output.FullName, "--track-name", "test-tool.exe", "--no-proxy"]);
            using (var pipeline = new Pipeline(options, Start, "testboot"))
            {
                var collector = new EtwCollector(pipeline);
                enqueue(collector);
                collector.Drain(int.MaxValue, 0);
                pipeline.FlushAll(At(100));
            }
            return Json.ReadJsonl<EventRecord>(Path.Combine(output.FullName, "events.jsonl")).ToArray();
        }
        finally { output.Delete(recursive: true); }
    }

    private static EtwCollector.FileEv Open(int time, int pid, ulong obj, string path) =>
        new(At(time), pid, "file_create", path, obj, 0, null, "FileIO/Create", 3);

    private static EtwCollector.FileEv Read(int time, int pid, ulong obj, ulong key = 0, ulong irp = 0) =>
        new(At(time), pid, "file_read", null, obj, key, 100, "FileIO/Read", 3, irp);

    [Fact]
    public void ReadResolvesObjectOrFileKeyAndReleaseInvalidatesOldObject()
    {
        var events = Capture(etw =>
        {
            etw.Enq(new EtwCollector.ProcStart(At(1), Tool, 0, "test-tool.exe", null, "Start", 0));
            etw.Enq(Open(2, Tool, 44, @"\??\C:\project\.env"));
            etw.Enq(Read(3, Tool, 44));
            etw.Enq(new EtwCollector.FileRelease(At(4), 44));
            etw.Enq(Read(5, Tool, 44));
            etw.Enq(new EtwCollector.FileName(At(6), 44, @"C:\other\profile.ini"));
            etw.Enq(Read(7, Tool, 44)); // 同数值的 FileKey 不参与 FileObject 查询。
            etw.Enq(Read(8, Tool, 55, 44));
            etw.Enq(new EtwCollector.FileName(At(9), 44, null));
            etw.Enq(Read(10, Tool, 55, 44));
            etw.Enq(Open(11, Tool, 44, @"C:\project\new.txt"));
            etw.Enq(new EtwCollector.FileRelease(At(4), 44)); // 较旧的 Close 晚到。
            etw.Enq(Read(12, Tool, 44));
        });

        var reads = events.Where(row => row.Type == "file_read").ToArray();
        Assert.Equal([@"C:\project\.env", "", "", @"C:\other\profile.ini", "", @"C:\project\new.txt"],
            reads.Select(row => row.Path));
        Assert.Equal(@"\??\C:\project\.env", reads[0].RawPath);
    }

    [Fact]
    public void ProcessingQueueUsesNewInstanceWhenPreviousPidWasUntracked()
    {
        var events = Capture(etw =>
        {
            etw.Handle(new EtwCollector.ProcStart(At(1), Tool, 0, "noise.exe", null, "Start", 0));
            etw.Enq(Open(2, Tool, 55, @"C:\noise\secret.key"));
            etw.Enq(Read(3, Tool, 55, irp: 10));
            etw.Enq(new EtwCollector.ProcStart(At(4), Tool, 0, "test-tool.exe", null, "Start", 0));
            etw.Enq(Open(5, Tool, 55, @"C:\project\.env"));
            etw.Enq(Read(6, Tool, 55, irp: 20));
        });
        var start = Assert.Single(events, row => row.Type == "process_start");
        var read = Assert.Single(events, row => row.Type == "file_read");
        Assert.Equal((start.Proc, @"C:\project\.env", 20UL), (read.Proc, read.Path, read.Irp));
        Assert.DoesNotContain(events, row => row.Path?.Contains("secret.key") == true);
    }

    [Fact]
    public void ReadCompletionRequiresMatchingSuccessAndPositiveActualBytes()
    {
        var rows = Capture(etw =>
        {
            etw.Enq(new EtwCollector.ProcStart(At(1), Tool, 0, "test-tool.exe", null, "Start", 0));
            etw.Enq(new EtwCollector.ProcStart(At(1), Noise, 0, "noise.exe", null, "Start", 0));
            etw.Enq(Open(2, Tool, 44, @"C:\project\.env"));
            etw.Enq(new EtwCollector.FileEnd(At(3), 17, 10, 0, "End", 3)); // 无匹配读请求
            etw.Enq(Read(4, Tool, 44, irp: 18));
            etw.Enq(new EtwCollector.FileEnd(At(5), 18, 42, 0, "End", 3));
            etw.Enq(new EtwCollector.FileEnd(At(6), 18, 42, 0, "End", 3)); // 重复
            etw.Enq(Read(7, Tool, 44, irp: 19));
            etw.Enq(new EtwCollector.FileEnd(At(8), 19, 10, -1, "End", 3));
            etw.Enq(Read(9, Tool, 44, irp: 20));
            etw.Enq(new EtwCollector.FileEnd(At(10), 20, 0, 0, "End", 3));
            etw.Enq(Read(11, Tool, 44, irp: 21));
            etw.Enq(new EtwCollector.FileEnd(At(12), 21, 101, 0, "End", 3));
            etw.Enq(Read(13, Tool, 44, irp: 22));
            etw.Enq(Read(14, Noise, 44, irp: 22)); // 上次完成丢失，IRP 已被其他进程重用
            etw.Enq(new EtwCollector.FileEnd(At(15), 22, 9, 0, "End", 3));
        });

        Assert.Equal(5, rows.Count(row => row.Type == "file_read" && row.Bytes == 100));
        var done = Assert.Single(rows, row => row.Type == "file_read_done");
        Assert.Equal((Tool, @"C:\project\.env", At(4), 42L), (done.Pid, done.Path, done.ReadRequestUtc, done.Bytes));
    }

    [Theory]
    [InlineData(@"\Device\harddiskvolume5\Folder\.env", @"D:\Folder\.env")]
    [InlineData(@"\Device\HarddiskVolume50\.env", @"\Device\HarddiskVolume50\.env")]
    [InlineData(@"\??\UNC\server\share\.env", @"\\server\share\.env")]
    public void DevicePathUsesCompleteVolumeName(string path, string expected)
    {
        var devices = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { [@"\Device\HarddiskVolume5"] = "D:" };
        Assert.Equal(expected, Native.NormalizeFilePath(path, devices));
    }
}
