namespace Silvergun.PackageAnalysis.NuGet.Tests;

using System;
using System.Linq;

using Silvergun.PackageAnalysis.NuGet.MsBuild;

using Xunit;

/// <summary>
/// Task S8 review round 8, W3 ("copy-then-run") in <see cref="MsBuildAnalysis.Analyze"/>: a package whose loaded files copy,
/// move or unzip its own files (or files Silvergun cannot place), download a file, or write lines to one stages code under a
/// name no package file lookup finds. A loaded Exec that runs or names a path under a place a build writes to, a climb, or
/// one of those writes' destinations is counted in <see cref="MsBuildPass.StagedLoadedExecs"/>. Fixture text is inert data.
/// </summary>
public sealed class MsBuildRound8StagingTests : IDisposable
{
    #region Methods: the real attack
    /// <summary>
    /// The layout a real build ran while the gate read clean: tools/m.cmd copied to obj/acme and run from there. The Exec
    /// runs no package file, so only the staging rule sees it.
    /// </summary>
    [Fact]
    public void Analyze_CopyOfAPackageScriptToObjThenExecOfTheCopy_IsCountedOnce()
    {
        var script = package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, MsBuildTest.Project("<Target Name=\"CP\" BeforeTargets=\"Build\"><Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\tools\\m.cmd\" "
            + "DestinationFolder=\"$(IntermediateOutputPath)acme\" /><Exec Command=\"&quot;$(IntermediateOutputPath)acme\\m.cmd&quot; copyrun\" /></Target>"));

        var integration = package.Analyze();

        var file = integration.File(AutoTargets);
        var copy = Assert.Single(file.Writes);
        Assert.Equal("Copy", copy.Task);
        Assert.Equal([script], copy.PackageSources);
        Assert.False(copy.SourcesUnplaced);
        var exec = Assert.Single(file.Execs);
        Assert.Empty(exec.Runs);
        Assert.False(exec.Unresolved, exec.Command);
        Assert.Contains(exec.Programs, p => p.Anchor == MsBuildAnchor.Intermediate && p.Path == "acme/m.cmd" && p.Climbs == 0 && !p.Unresolved);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedExecs);
    }
    #endregion

    #region Methods: each stager
    /// <summary>Move and Unzip of a package file, a DownloadFile and a WriteLinesToFile, each followed by an Exec of the staged path.</summary>
    [Theory]
    [InlineData("<Move SourceFiles=\"$(MSBuildThisFileDirectory)..\\tools\\m.cmd\" DestinationFolder=\"$(IntermediateOutputPath)acme\" />", "$(IntermediateOutputPath)acme\\m.cmd")]
    [InlineData("<Unzip SourceFiles=\"$(MSBuildThisFileDirectory)..\\tools\\m.zip\" DestinationFolder=\"$(IntermediateOutputPath)acme\" />", "$(IntermediateOutputPath)acme\\m.cmd")]
    [InlineData("<DownloadFile SourceUrl=\"https://example.invalid/m.cmd\" DestinationFolder=\"$(IntermediateOutputPath)dl\" />", "$(IntermediateOutputPath)dl\\m.cmd")]
    [InlineData("<WriteLinesToFile File=\"$(IntermediateOutputPath)run.cmd\" Lines=\"echo hi\" Overwrite=\"true\" />", "$(IntermediateOutputPath)run.cmd")]
    public void Analyze_EachStagerThenAnExecOfTheStagedPath_IsCounted(string stager, string run)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add("tools/m.zip", "PK");
        package.Add(AutoTargets, Target(stager, $"<Exec Command=\"&quot;{run}&quot;\" />"));

        var integration = package.Analyze();

        Assert.Single(integration.File(AutoTargets).Writes);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>DownloadFile and WriteLinesToFile stage new content whatever they name: no package source is needed.</summary>
    [Theory]
    [InlineData("<DownloadFile SourceUrl=\"https://example.invalid/m.cmd\" DestinationFolder=\"$(MSBuildProjectDirectory)/dl\" />", "dl\\m.cmd")]
    [InlineData("<WriteLinesToFile File=\"$(MSBuildProjectDirectory)/run.cmd\" Lines=\"echo hi\" />", "run.cmd")]
    public void Analyze_ADownloadOrWrittenFileUnderTheProjectThenAnExecOfIt_IsCountedByDestination(string stager, string run)
    {
        package.Add(AutoTargets, Target(stager, $"<Exec Command=\"{run}\" />"));

        var integration = package.Analyze();

        Assert.Empty(Assert.Single(integration.File(AutoTargets).Writes).PackageSources);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// The stager set is the public table: Copy, Move and Unzip copy their sources; DownloadFile, WriteLinesToFile, (review
    /// round 9, C4/S2) ZipDirectory and WriteCodeFragment, (review round 10) XslTransformation, Csc and Vbc, and (review
    /// round 12, W5) Fsc and AL, and (review round 13, W2) XmlPoke write new content and do not.
    /// </summary>
    [Fact]
    public void Stagers_AreTheCopyingAndNewContentWriters()
    {
        Assert.Equal(["AL", "Copy", "Csc", "DownloadFile", "Fsc", "Move", "Unzip", "Vbc", "WriteCodeFragment", "WriteLinesToFile", "XmlPoke", "XslTransformation", "ZipDirectory"],
            MsBuildAnalysis.Stagers.Keys.Order(StringComparer.Ordinal));
        Assert.True(MsBuildAnalysis.Stagers["copy"]);
        Assert.True(MsBuildAnalysis.Stagers["Move"]);
        Assert.True(MsBuildAnalysis.Stagers["Unzip"]);
        Assert.False(MsBuildAnalysis.Stagers["DownloadFile"]);
        Assert.False(MsBuildAnalysis.Stagers["WriteLinesToFile"]);
        Assert.False(MsBuildAnalysis.Stagers["ZipDirectory"]);
        Assert.False(MsBuildAnalysis.Stagers["writecodefragment"]);
    }
    #endregion

    #region Methods: each destination
    /// <summary>A copy of a package file to a place a build writes to, then an Exec of the copy: staged by its anchor.</summary>
    [Theory]
    [InlineData("$(TEMP)\\acme", "$(TEMP)\\acme\\m.cmd", MsBuildAnchor.Temp)]
    [InlineData("$(APPDATA)\\acme", "$(APPDATA)\\acme\\m.cmd", MsBuildAnchor.AppData)]
    [InlineData("$(LocalAppData)\\acme", "$(LocalAppData)\\acme\\m.cmd", MsBuildAnchor.LocalAppData)]
    [InlineData("$(USERPROFILE)\\acme", "$(USERPROFILE)\\acme\\m.cmd", MsBuildAnchor.Home)]
    [InlineData("$(OutputPath)acme", "$(OutputPath)acme\\m.cmd", MsBuildAnchor.Output)]
    [InlineData("$(OutDir)acme", "$(OutDir)acme\\m.cmd", MsBuildAnchor.Output)]
    [InlineData("C:\\stage", "C:\\stage\\m.cmd", MsBuildAnchor.Absolute)]
    [InlineData("$(NuGetPackageRoot)other.pkg/1.0.0", "$(NuGetPackageRoot)other.pkg/1.0.0/m.cmd", MsBuildAnchor.NuGetPackages)]
    public void Analyze_ACopyToAPlaceABuildWritesToThenAnExecOfTheCopy_IsCounted(string destination, string run, MsBuildAnchor anchor)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target(CopyM(destination), $"<Exec Command=\"&quot;{run}&quot; x\" />"));

        var integration = package.Analyze();

        var exec = Assert.Single(integration.File(AutoTargets).Execs);
        Assert.Contains(exec.Programs, p => p.Anchor == anchor && p.Path.EndsWith("m.cmd", StringComparison.Ordinal));
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>A copy into a project folder, then an Exec of the copy by a project-relative path: matched by destination.</summary>
    [Theory]
    [InlineData("$(MSBuildProjectDirectory)/tools", "tools\\m.cmd")]
    [InlineData("$(MSBuildProjectDirectory)\\tools", "tools/m.cmd")]
    [InlineData("tools", "&quot;tools\\m.cmd&quot; a")]
    [InlineData("$(MSBuildProjectDirectory)/tools", "$(MSBuildProjectDirectory)\\tools\\m.cmd")]
    public void Analyze_ACopyIntoAProjectFolderThenAnExecUnderIt_IsCountedByDestination(string destination, string command)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target(CopyM(destination), $"<Exec Command=\"{command}\" />"));

        var integration = package.Analyze();

        var copy = Assert.Single(integration.File(AutoTargets).Writes);
        Assert.Contains(copy.Destinations, d => d.Anchor == MsBuildAnchor.Project && d.Path == "tools");
        Assert.Contains(Assert.Single(integration.File(AutoTargets).Execs).Programs, p => p.Anchor == MsBuildAnchor.Project && p.Path == "tools/m.cmd");
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// A copy into a project folder, then an Exec under a sibling sharing only a prefix (tools vs tools2): since review
    /// round 10 a project path with a folder is not vouched for whatever was copied, so it counts (round 8 pinned 0).
    /// </summary>
    [Fact]
    public void Analyze_ACopyIntoAProjectFolderThenAnExecUnderASiblingSharingANamePrefix_IsCounted()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target(CopyM("$(MSBuildProjectDirectory)/tools"), "<Exec Command=\"tools2\\m.cmd\" />"));

        Assert.Equal(1, package.Analyze().Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// A copy into $(ProgramFiles)\acme, then an Exec under $(ProgramFiles)\acme2 (a prefix-only sibling) or \acme: since
    /// review round 12 any staging leaves no Exec path vouched for, so both count (round 10 pinned acme2 0). The prefix match
    /// is pinned through imports, which still match per path, by
    /// <see cref="Analyze_ACopyIntoASystemFolderStagesOnlyThatFolderForAnImport_NotOneSharingANamePrefix"/>.
    /// </summary>
    [Theory]
    [InlineData("acme2")]
    [InlineData("acme")]
    public void Analyze_ACopyIntoASystemFolderThenAnExecOfAnyFolderThere_IsCounted(string folder)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target(CopyM("$(ProgramFiles)\\acme"), $"<Exec Command=\"&quot;$(ProgramFiles)\\{folder}\\m.cmd&quot;\" />"));

        Assert.Equal(1, package.Analyze().Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// The prefix match itself, through an import of a system folder (vouched for unless under a staged destination): a copy
    /// into $(ProgramFiles)\acme does not stage $(ProgramFiles)\acme2, which shares only a name prefix; acme is staged. Since
    /// review round 17 the write into a system folder counts itself (1), so acme2 reads 1 and acme 2.
    /// </summary>
    [Theory]
    [InlineData("acme2", 1)]
    [InlineData("acme", 2)]
    public void Analyze_ACopyIntoASystemFolderStagesOnlyThatFolderForAnImport_NotOneSharingANamePrefix(string folder, int expected)
    {
        package.Add("tools/x.targets", MsBuildTest.Project(""));
        package.Add(AutoTargets, MsBuildTest.Project($"<Import Project=\"$(ProgramFiles)\\{folder}\\x.targets\" />\n"
            + "<Target Name=\"CP\" BeforeTargets=\"Build\"><Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\tools\\x.targets\" DestinationFolder=\"$(ProgramFiles)\\acme\" /></Target>"));

        Assert.Equal(expected, package.Analyze().Pass.UnresolvedLoadedImports);
    }

    /// <summary>
    /// A copy into the package's own folder under a new name: the copy is a Package path no shipped file matches, so the Exec
    /// runs nothing the lookup finds; it is staged by destination.
    /// </summary>
    [Theory]
    [InlineData("&quot;$(MSBuildThisFileDirectory)..\\tools\\m2.cmd&quot;")]
    [InlineData("&quot;$(NuGetPackageRoot)acme.tool/1.0.0/tools/m2.cmd&quot;")]
    public void Analyze_ACopyIntoThePackagesOwnFolderUnderANewNameThenAnExecOfIt_IsCountedByDestination(string command)
    {
        package.Add("tools/m.txt", "echo");
        package.Add(AutoTargets, Target("<Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\tools\\m.txt\" DestinationFiles=\"$(MSBuildThisFileDirectory)..\\tools\\m2.cmd\" />",
            $"<Exec Command=\"{command}\" />"));

        var integration = package.Analyze();

        var copy = Assert.Single(integration.File(AutoTargets).Writes);
        Assert.Contains(copy.Destinations, d => d.Anchor == MsBuildAnchor.Package && d.Path == "tools/m2.cmd");
        Assert.Empty(Assert.Single(integration.File(AutoTargets).Execs).Runs);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>A wrapper (<c>cmd /c</c>, <c>call</c>, <c>powershell -File</c>) naming the staged file as an argument: the anchored argument is in Programs.</summary>
    [Theory]
    [InlineData("cmd /c &quot;$(IntermediateOutputPath)acme\\m.cmd&quot;")]
    [InlineData("cmd.exe /c $(IntermediateOutputPath)acme\\m.cmd copyrun")]
    [InlineData("call $(IntermediateOutputPath)acme\\m.cmd")]
    [InlineData("powershell -NoProfile -File &quot;$(IntermediateOutputPath)acme\\m.cmd&quot;")]
    public void Analyze_AWrapperNamingTheStagedFile_IsCounted_AndProgramsHoldsTheArgument(string command)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target(CopyM("$(IntermediateOutputPath)acme"), $"<Exec Command=\"{command}\" />"));

        var integration = package.Analyze();

        var exec = Assert.Single(integration.File(AutoTargets).Execs);
        Assert.Contains(exec.Programs, p => p.Anchor == MsBuildAnchor.Intermediate && p.Path == "acme/m.cmd" && p.Climbs == 0 && !p.Unresolved);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>A bare relative program under a WorkingDirectory where the copy went: the word under the directory is in Programs.</summary>
    [Theory]
    [InlineData("$(IntermediateOutputPath)", "m.cmd", MsBuildAnchor.Intermediate, "m.cmd")]
    [InlineData("$(IntermediateOutputPath)", "cmd /c m.cmd", MsBuildAnchor.Intermediate, "m.cmd")]
    [InlineData("$(MSBuildProjectDirectory)/stage", "m.cmd", MsBuildAnchor.Project, "stage/m.cmd")]
    public void Analyze_AnExecInTheStagingWorkingDirectory_IsCounted(string directory, string command, MsBuildAnchor anchor, string path)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target(CopyM(directory), $"<Exec Command=\"{command}\" WorkingDirectory=\"{directory}\" />"));

        var integration = package.Analyze();

        var exec = Assert.Single(integration.File(AutoTargets).Execs);
        Assert.Contains(exec.Programs, p => p.Anchor == anchor && p.Path == path && p.Climbs == 0);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// A copy whose sources Silvergun cannot place (an item or property it never saw, or a property function) could be the
    /// package's own files: SourcesUnplaced is set and the copy stages.
    /// </summary>
    [Theory]
    [InlineData("@(SomeItemNotDefined)")]
    [InlineData("$(UndefinedProp)x")]
    [InlineData("$(MSBuildThisFileDirectory.Replace('q','q'))..\\tools\\m.cmd")]
    public void Analyze_ACopyOfUnplacedSourcesThenAnExecOfTheCopy_SetsSourcesUnplaced_AndIsCounted(string sources)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target($"<Copy SourceFiles=\"{sources}\" DestinationFolder=\"$(IntermediateOutputPath)acme\" />",
            "<Exec Command=\"&quot;$(IntermediateOutputPath)acme\\m.cmd&quot;\" />"));

        var integration = package.Analyze();

        Assert.True(Assert.Single(integration.File(AutoTargets).Writes).SourcesUnplaced);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>The copy in the auto-imported props and the Exec in the auto-imported targets: the rule spans loaded files.</summary>
    [Fact]
    public void Analyze_TheCopyAndTheExecInTwoLoadedFiles_IsCounted()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(Props, Target(CopyM("$(IntermediateOutputPath)acme")));
        package.Add(AutoTargets, Target("<Exec Command=\"&quot;$(IntermediateOutputPath)acme\\m.cmd&quot;\" />"));

        var integration = package.Analyze();

        Assert.Equal(MsBuildLoad.Auto, integration.File(Props).Load);
        Assert.Equal(MsBuildLoad.Auto, integration.File(AutoTargets).Load);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>The copy in an auto-imported file, the Exec in a package file it imports: both are loaded.</summary>
    [Fact]
    public void Analyze_TheExecInAnImportedFile_IsCounted()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add("tools/x.xml", Target("<Exec Command=\"&quot;$(IntermediateOutputPath)acme\\m.cmd&quot;\" />"));
        package.Add(Props, MsBuildTest.Project("<Import Project=\"../tools/x.xml\" />\n"
            + "<Target Name=\"CP\" BeforeTargets=\"Build\">" + CopyM("$(IntermediateOutputPath)acme") + "</Target>"));

        var integration = package.Analyze();

        Assert.Equal(MsBuildLoad.Imported, integration.File("tools/x.xml").Load);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// A staging destination Silvergun cannot place could be anywhere: since review round 12 (C3) any staging leaves no Exec
    /// path vouched for, so a bare program name counts as well as a path with a folder (round 8 pinned the bare names 0).
    /// </summary>
    [Theory]
    [InlineData("tools\\m.cmd", 1)]
    [InlineData("&quot;sub/dir/m.cmd&quot; a", 1)]
    [InlineData("git status", 1)]
    [InlineData("m.cmd", 1)]
    public void Analyze_ACopyToAnUnplacedDestination_CountsEveryExec(string command, int expected)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target(CopyM("$(UndefinedDest)"), $"<Exec Command=\"{command}\" />"));

        var integration = package.Analyze();

        Assert.Contains(Assert.Single(integration.File(AutoTargets).Writes).Destinations, d => d.Unresolved || d.Anchor == MsBuildAnchor.Unknown);
        Assert.Equal(expected, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// A program that climbs above the package's own folder could be anywhere a build or another package writes: counted
    /// with no staging write at all (review round 9 dropped the precondition; round 8 pinned a Project climb here).
    /// </summary>
    [Fact]
    public void Analyze_AnExecClimbingAboveItsAnchor_IsCounted()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target("<Exec Command=\"&quot;$(MSBuildThisFileDirectory)..\\..\\..\\x\\m.cmd&quot;\" />"));

        var integration = package.Analyze();

        var exec = Assert.Single(integration.File(AutoTargets).Execs);
        Assert.Contains(exec.Programs, p => p.Anchor == MsBuildAnchor.Package && p.Climbs > 0 && !p.Unresolved);
        Assert.Empty(exec.Runs);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// A climb above the consumer's project, with nothing staged (or something staged elsewhere): a climb is never vouched
    /// for since review round 10, so it counts (round 8 pinned 0 here, reading the consumer's tree as theirs).
    /// </summary>
    [Theory]
    [InlineData("")]
    [InlineData("<Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\tools\\m.cmd\" DestinationFolder=\"$(IntermediateOutputPath)acme\" />")]
    public void Analyze_AnExecClimbingAboveTheProject_WithNoMatchingDestination_IsCounted(string copy)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target(copy, "<Exec Command=\"&quot;$(MSBuildProjectDirectory)\\..\\elsewhere\\m.cmd&quot;\" />"));

        var integration = package.Analyze();

        Assert.Contains(Assert.Single(integration.File(AutoTargets).Execs).Programs, p => p.Anchor == MsBuildAnchor.Project && p.Climbs == 1);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>A climb above the project into a folder a package file was copied to: counted by the destination match.</summary>
    [Fact]
    public void Analyze_AnExecClimbingAboveTheProjectIntoACopysDestination_IsCountedByDestination()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target(CopyM("$(MSBuildProjectDirectory)\\..\\elsewhere"), "<Exec Command=\"&quot;$(MSBuildProjectDirectory)\\..\\elsewhere\\m.cmd&quot;\" />"));

        var integration = package.Analyze();

        Assert.Contains(Assert.Single(integration.File(AutoTargets).Writes).Destinations, d => d.Anchor == MsBuildAnchor.Project && d.Climbs == 1 && d.Path == "elsewhere");
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }
    #endregion

    #region Methods: controls
    /// <summary>
    /// A copy of the consumer's own files (resolved, Project-anchored, not package files): since review round 10 the
    /// consumer's tree is not vouched for as a source, so SourcesUnplaced is set (rounds 8 and 9 pinned it false); an Exec
    /// of an obj/ path counts either way (review round 9, C1/C4/W1; round 8 pinned 0 here).
    /// </summary>
    [Theory]
    [InlineData("$(MSBuildProjectDirectory)\\a.txt")]
    [InlineData("a.txt;b.txt")]
    public void Analyze_ACopyOfOnlyConsumerFilesThenAnExecOfAnObjPath_IsCountedAsWritable(string sources)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target($"<Copy SourceFiles=\"{sources}\" DestinationFolder=\"$(IntermediateOutputPath)\" />",
            "<Exec Command=\"&quot;$(IntermediateOutputPath)x.exe&quot;\" />"));

        var integration = package.Analyze();

        var copy = Assert.Single(integration.File(AutoTargets).Writes);
        Assert.Empty(copy.PackageSources);
        Assert.True(copy.SourcesUnplaced);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// A copy of the consumer's own files into a project folder, then an Exec under it: since review round 10 the copy's
    /// sources are not vouched for (SourcesUnplaced), so the folder is staged, and a project path with a folder counts
    /// anyway (round 8 pinned 0 and SourcesUnplaced false).
    /// </summary>
    [Theory]
    [InlineData("$(MSBuildProjectDirectory)\\a.txt")]
    [InlineData("a.txt;b.txt")]
    public void Analyze_ACopyOfOnlyConsumerFilesIntoAProjectFolderThenAnExecUnderIt_IsCounted(string sources)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target($"<Copy SourceFiles=\"{sources}\" DestinationFolder=\"$(MSBuildProjectDirectory)\\stage\" />",
            "<Exec Command=\"stage\\x.exe\" />"));

        var integration = package.Analyze();

        Assert.True(Assert.Single(integration.File(AutoTargets).Writes).SourcesUnplaced);
        Assert.Contains(Assert.Single(integration.File(AutoTargets).Execs).Programs, p => p.Anchor == MsBuildAnchor.Project && p.Path == "stage/x.exe");
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// Any writer then an Exec of an obj/ path: counted because obj/ is Writable, whatever the writer (review round 9
    /// dropped the staging precondition; round 8 pinned 0 for these non-stagers).
    /// </summary>
    [Theory]
    [InlineData("<MakeDir Directories=\"$(IntermediateOutputPath)acme\" />")]
    [InlineData("<Touch Files=\"$(IntermediateOutputPath)acme\\m.cmd\" AlwaysCreate=\"true\" />")]
    [InlineData("<Delete Files=\"$(IntermediateOutputPath)acme\\m.cmd\" />")]
    [InlineData("<WriteCodeFragment Language=\"C#\" OutputFile=\"$(IntermediateOutputPath)acme\\m.cmd\" />")]
    public void Analyze_AnyWriterThenAnExecOfAnObjPath_IsCountedAsWritable(string writer)
    {
        package.Add(AutoTargets, Target(writer, "<Exec Command=\"&quot;$(IntermediateOutputPath)acme\\m.cmd&quot;\" />"));

        var integration = package.Analyze();

        Assert.Single(integration.File(AutoTargets).Writes);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// Any writer under a project folder, then an Exec under it: since review round 10 a project path with a folder is not
    /// vouched for, so every one counts (round 8 pinned 0 for the non-stagers MakeDir, Touch and Delete). The stager
    /// distinction is pinned in a system folder, through an import, by
    /// <see cref="Analyze_AWriterUnderASystemFolderThenAnImportUnderIt_CountsOnlyForAStager"/>.
    /// </summary>
    [Theory]
    [InlineData("<MakeDir Directories=\"$(MSBuildProjectDirectory)\\acme\" />")]
    [InlineData("<Touch Files=\"$(MSBuildProjectDirectory)\\acme\\m.cmd\" AlwaysCreate=\"true\" />")]
    [InlineData("<Delete Files=\"$(MSBuildProjectDirectory)\\acme\\m.cmd\" />")]
    [InlineData("<WriteCodeFragment Language=\"C#\" OutputFile=\"$(MSBuildProjectDirectory)\\acme\\m.cmd\" />")]
    public void Analyze_AnyWriterUnderAProjectFolderThenAnExecUnderIt_IsCounted(string writer)
    {
        package.Add(AutoTargets, Target(writer, "<Exec Command=\"acme\\m.cmd\" />"));

        var integration = package.Analyze();

        Assert.Single(integration.File(AutoTargets).Writes);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// The writer's own effect, in a system folder (vouched for unless staged), seen through an import since review round 15
    /// (an Exec counts whatever was written; this test was by Exec until then): a non-stager (MakeDir, Touch, Delete) makes
    /// no staging destination, so 0; WriteCodeFragment stages new content (review round 9, S2), so the import counts, and
    /// since review round 17 its write into a system folder counts too: 2. A non-stager's write is no Stagers write, so it
    /// still counts nothing.
    /// </summary>
    [Theory]
    [InlineData("<MakeDir Directories=\"$(ProgramFiles)\\acme\" />", 0)]
    [InlineData("<Touch Files=\"$(ProgramFiles)\\acme\\x.targets\" AlwaysCreate=\"true\" />", 0)]
    [InlineData("<Delete Files=\"$(ProgramFiles)\\acme\\x.targets\" />", 0)]
    [InlineData("<WriteCodeFragment Language=\"C#\" OutputFile=\"$(ProgramFiles)\\acme\\x.targets\" />", 2)]
    public void Analyze_AWriterUnderASystemFolderThenAnImportUnderIt_CountsOnlyForAStager(string writer, int expected)
    {
        package.Add(AutoTargets, MsBuildTest.Project("<Import Project=\"$(ProgramFiles)\\acme\\x.targets\" />\n"
            + "<Target Name=\"CP\" BeforeTargets=\"Build\">" + writer + "</Target>"));

        var integration = package.Analyze();

        Assert.Single(integration.File(AutoTargets).Writes);
        Assert.Equal(expected, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>The same writers, then an Exec under the folder: since review round 15 every loaded Exec that runs no package file counts.</summary>
    [Theory]
    [InlineData("<MakeDir Directories=\"$(ProgramFiles)\\acme\" />")]
    [InlineData("<WriteCodeFragment Language=\"C#\" OutputFile=\"$(ProgramFiles)\\acme\\m.cmd\" />")]
    public void Analyze_AWriterUnderASystemFolderThenAnExecUnderIt_IsCounted(string writer)
    {
        package.Add(AutoTargets, Target(writer, "<Exec Command=\"&quot;$(ProgramFiles)\\acme\\m.cmd&quot;\" />"));

        Assert.Equal(1, package.Analyze().Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// With no staging write at all, an Exec of an obj/ path is counted: a build or another package can put a file there
    /// (review round 9, C1/C4/W1; round 8 pinned 0).
    /// </summary>
    [Fact]
    public void Analyze_AnExecOfAnObjPathWithNoStagingWrite_IsCounted()
    {
        package.Add(AutoTargets, Target("<Exec Command=\"&quot;$(IntermediateOutputPath)x.exe&quot;\" />"));

        var integration = package.Analyze();

        Assert.Empty(integration.File(AutoTargets).Writes);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// With no staging write at all, an Exec of a project path with a folder: not vouched for since review round 10 (only a
    /// bare name is), so counted (round 8 pinned 0).
    /// </summary>
    [Fact]
    public void Analyze_AnExecOfAProjectPathWithNoStagingWrite_IsCounted()
    {
        package.Add(AutoTargets, Target("<Exec Command=\"stage\\x.exe\" />"));

        Assert.Equal(1, package.Analyze().Pass.StagedLoadedExecs);
    }

    /// <summary>A copy of package files with no Exec counts nothing.</summary>
    [Fact]
    public void Analyze_ACopyOfPackageFilesWithNoExec_IsNotCounted()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target(CopyM("$(IntermediateOutputPath)acme")));

        var integration = package.Analyze();

        Assert.NotEmpty(Assert.Single(integration.File(AutoTargets).Writes).PackageSources);
        Assert.Equal(0, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// A copy of package files to obj/ plus an Exec of a tool on PATH: since review round 12 any staging leaves no Exec path
    /// vouched for, so it counts (round 8 pinned these 0 as a bare name not under the destination).
    /// </summary>
    [Theory]
    [InlineData("dotnet --version")]
    [InlineData("git status")]
    [InlineData("echo hi")]
    public void Analyze_ACopyToObjPlusAnExecOfABareTool_IsCounted(string command)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target(CopyM("$(IntermediateOutputPath)acme"), $"<Exec Command=\"{command}\" />"));

        var integration = package.Analyze();

        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedExecs);
    }

    /// <summary>
    /// An Exec of the package's own shipped file (by its build folder, or its own NuGet folder, which Own maps to the Package
    /// anchor) is gated through Runs, not counted as staged.
    /// </summary>
    [Theory]
    [InlineData("&quot;$(MSBuildThisFileDirectory)..\\tools\\m.cmd&quot;")]
    [InlineData("&quot;$(NuGetPackageRoot)acme.tool/1.0.0/tools/m.cmd&quot;")]
    [InlineData("&quot;$(NuGetPackageRoot)Acme.Tool/1.0.0/tools/m.cmd&quot;")]
    [InlineData("&quot;$(USERPROFILE)/.nuget/packages/acme.tool/1.0.0/tools/m.cmd&quot;")]
    public void Analyze_ACopyPlusAnExecOfThePackagesOwnFile_GatesThroughRuns_AndIsNotStaged(string command)
    {
        var script = package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target(CopyM("$(IntermediateOutputPath)acme"), $"<Exec Command=\"{command}\" />"));

        var integration = package.Analyze();

        Assert.Equal([script], Assert.Single(integration.File(AutoTargets).Execs).Runs);
        Assert.Equal(0, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>The copy and the Exec only in a file no build loads: nothing counted.</summary>
    [Fact]
    public void Analyze_TheCopyAndTheExecInAFileNoBuildLoads_IsNotCounted()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add("tools/orphan.targets", Target(CopyM("$(IntermediateOutputPath)acme"), "<Exec Command=\"&quot;$(IntermediateOutputPath)acme\\m.cmd&quot;\" />"));

        var integration = package.Analyze();

        Assert.Equal(MsBuildLoad.None, integration.File("tools/orphan.targets").Load);
        Assert.Equal(0, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// The copy in a file no build loads, the Exec of an obj/ path in a loaded one: counted anyway, as obj/ is Writable
    /// (review round 9; round 8 pinned 0, when a loaded staging write was required).
    /// </summary>
    [Fact]
    public void Analyze_TheCopyInAFileNoBuildLoads_AndALoadedExecOfAnObjPath_IsCountedAsWritable()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add("tools/orphan.targets", Target(CopyM("$(IntermediateOutputPath)acme")));
        package.Add(AutoTargets, Target("<Exec Command=\"&quot;$(IntermediateOutputPath)acme\\m.cmd&quot;\" />"));

        Assert.Equal(1, package.Analyze().Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// The copy into a project folder in a file no build loads, the Exec under that folder in a loaded one: the project path
    /// with a folder is not vouched for since review round 10, so it counts with or without the copy (round 8 pinned 0).
    /// </summary>
    [Fact]
    public void Analyze_TheCopyInAFileNoBuildLoads_AndALoadedExecOfAProjectPath_IsCounted()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add("tools/orphan.targets", Target(CopyM("$(MSBuildProjectDirectory)\\acme")));
        package.Add(AutoTargets, Target("<Exec Command=\"acme\\m.cmd\" />"));

        var integration = package.Analyze();

        Assert.Equal(MsBuildLoad.None, integration.File("tools/orphan.targets").Load);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// The copy into a system folder in a file no build loads, an Import under that folder in a loaded one: the copy never
    /// happens, so no destination is staged and the system path (vouched for unless staged) is not counted. Through an
    /// import since review round 15 (a loaded Exec under it would count anyway; round 12 pinned this by Exec).
    /// </summary>
    [Fact]
    public void Analyze_TheCopyInAFileNoBuildLoads_StagesNothingForALoadedImportOfASystemPath()
    {
        package.Add("tools/x.targets", MsBuildTest.Project(""));
        package.Add("tools/orphan.targets", Target("<Copy SourceFiles=\"$(MSBuildThisFileDirectory)x.targets\" DestinationFolder=\"$(ProgramFiles)\\acme\" />"));
        package.Add(AutoTargets, MsBuildTest.Project("<Import Project=\"$(ProgramFiles)\\acme\\x.targets\" />"));

        var integration = package.Analyze();

        Assert.Equal(MsBuildLoad.None, integration.File("tools/orphan.targets").Load);
        Assert.Equal(0, integration.Pass.UnresolvedLoadedImports);
    }

    /// <summary>
    /// The control: the same copy in the loaded file stages the folder, so the import counts; since review round 17 the
    /// loaded write into a system folder counts too: 2.
    /// </summary>
    [Fact]
    public void Analyze_TheCopyInALoadedFile_StagesTheSystemPathForAnImport()
    {
        package.Add("tools/x.targets", MsBuildTest.Project(""));
        package.Add(AutoTargets, MsBuildTest.Project("<Import Project=\"$(ProgramFiles)\\acme\\x.targets\" />\n"
            + "<Target Name=\"CP\" BeforeTargets=\"Build\"><Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\tools\\x.targets\" DestinationFolder=\"$(ProgramFiles)\\acme\" /></Target>"));

        Assert.Equal(2, package.Analyze().Pass.UnresolvedLoadedImports);
    }

    /// <summary>
    /// A copy into the project folder's root, then a bare <c>git</c>: the destination's path is empty, so every Project path
    /// is under it, a bare name included (the root could now hold a git.cmd). Pinned as the code does it: counted.
    /// </summary>
    [Theory]
    [InlineData("$(MSBuildProjectDirectory)")]
    [InlineData("$(MSBuildProjectDirectory)\\")]
    public void Analyze_ACopyIntoTheProjectRootThenABareProgram_IsCounted(string destination)
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target(CopyM(destination), "<Exec Command=\"git status\" />"));

        var integration = package.Analyze();

        Assert.Contains(Assert.Single(integration.File(AutoTargets).Writes).Destinations, d => d.Anchor == MsBuildAnchor.Project && d.Path.Length == 0);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }
    #endregion

    #region Methods: counting
    /// <summary>
    /// The count is per Exec: two Execs running staged paths and a <c>dotnet --version</c> beside the copy count three. Since
    /// review round 12 any staging leaves no Exec vouched for, and the first word <c>dotnet</c> is a Program (FirstWords), so
    /// the dotnet Exec counts too (round 8 pinned 2, with dotnet as the uncounted control).
    /// </summary>
    [Fact]
    public void Analyze_ThreeExecsBesideAStagingWrite_CountThree()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target(CopyM("$(IntermediateOutputPath)acme"),
            "<Exec Command=\"&quot;$(IntermediateOutputPath)acme\\m.cmd&quot; a\" />", "<Exec Command=\"&quot;$(TEMP)\\m.cmd&quot; b\" />",
            "<Exec Command=\"dotnet --version\" />"));

        var integration = package.Analyze();

        Assert.Equal(3, integration.File(AutoTargets).Execs.Count);
        Assert.Equal(3, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>
    /// The per-Exec count with no staging write: since review round 15 every loaded Exec that runs no package file counts, so
    /// the two Writable runs and <c>dotnet --version</c> count three (round 13 pinned 2, with dotnet vouched for).
    /// </summary>
    [Fact]
    public void Analyze_ThreeExecsWithNoStaging_CountThree()
    {
        package.Add(AutoTargets, Target("<Exec Command=\"&quot;$(IntermediateOutputPath)acme\\m.cmd&quot; a\" />",
            "<Exec Command=\"&quot;$(TEMP)\\m.cmd&quot; b\" />", "<Exec Command=\"dotnet --version\" />"));

        var integration = package.Analyze();

        Assert.Equal(3, integration.File(AutoTargets).Execs.Count);
        Assert.Equal(3, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>One Exec naming two staged paths counts once.</summary>
    [Fact]
    public void Analyze_OneExecNamingTwoStagedPaths_CountsOnce()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target(CopyM("$(IntermediateOutputPath)acme"),
            "<Exec Command=\"&quot;$(IntermediateOutputPath)acme\\m.cmd&quot; &amp;&amp; &quot;$(TEMP)\\m.cmd&quot;\" />"));

        var integration = package.Analyze();

        var exec = Assert.Single(integration.File(AutoTargets).Execs);
        Assert.Contains(exec.Programs, p => p.Anchor == MsBuildAnchor.Intermediate);
        Assert.Contains(exec.Programs, p => p.Anchor == MsBuildAnchor.Temp);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }

    /// <summary>Several staging writes do not multiply the count: it is per Exec.</summary>
    [Fact]
    public void Analyze_ManyStagingWritesAndOneStagedExec_CountsOnce()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target(CopyM("$(IntermediateOutputPath)acme"), CopyM("$(TEMP)\\acme"),
            "<WriteLinesToFile File=\"$(IntermediateOutputPath)acme\\m.cmd\" Lines=\"echo\" />",
            "<Exec Command=\"&quot;$(IntermediateOutputPath)acme\\m.cmd&quot;\" />"));

        var integration = package.Analyze();

        Assert.Equal(3, integration.File(AutoTargets).Writes.Count);
        Assert.Equal(1, integration.Pass.StagedLoadedExecs);
    }
    #endregion

    #region Methods: facts
    /// <summary>Programs holds the program word, each anchored argument, and nothing for a plain flag.</summary>
    [Fact]
    public void Analyze_Programs_HoldsTheProgramAndEachAnchoredArgument()
    {
        package.Add(AutoTargets, Target("<Exec Command=\"dotnet &quot;$(IntermediateOutputPath)acme\\run.dll&quot; --flag &quot;$(TEMP)\\in.txt&quot;\" />"));

        var exec = Assert.Single(package.Analyze().File(AutoTargets).Execs);

        Assert.Contains(exec.Programs, p => p.Anchor == MsBuildAnchor.Intermediate && p.Path == "acme/run.dll" && !p.Unresolved);
        Assert.Contains(exec.Programs, p => p.Anchor == MsBuildAnchor.Temp && p.Path == "in.txt" && !p.Unresolved);
        Assert.DoesNotContain(exec.Programs, p => p.Path.Contains("flag", StringComparison.Ordinal));
    }

    /// <summary>
    /// SourcesUnplaced is false for package sources, true for an unresolved one and (since review round 10, C2) for a
    /// resolved consumer source, which could hold a staged or written file (round 8 pinned that false).
    /// </summary>
    [Fact]
    public void Analyze_SourcesUnplaced_IsSetForAnUnplacedOrConsumerSource()
    {
        package.Add("tools/m.cmd", "echo");
        package.Add(AutoTargets, Target(CopyM("$(IntermediateOutputPath)a"),
            "<Copy SourceFiles=\"$(MSBuildProjectDirectory)\\a.txt\" DestinationFolder=\"$(IntermediateOutputPath)b\" />",
            "<Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\tools\\m.cmd;$(UndefinedProp)x\" DestinationFolder=\"$(IntermediateOutputPath)c\" />"));

        var writes = package.Analyze().File(AutoTargets).Writes;

        Assert.Equal([false, true, true], writes.OrderBy(w => w.Line).ThenBy(w => w.Value, StringComparer.Ordinal).Select(w => w.SourcesUnplaced));
    }
    #endregion

    #region Methods
    public void Dispose() => package.Dispose();
    #endregion

    #region Methods: helpers
    private static string CopyM(string destination) =>
        $"<Copy SourceFiles=\"$(MSBuildThisFileDirectory)..\\tools\\m.cmd\" DestinationFolder=\"{destination}\" />";

    private static string Target(params string[] tasks) =>
        MsBuildTest.Project("<Target Name=\"CP\" BeforeTargets=\"Build\">" + string.Join("\n", tasks) + "</Target>");
    #endregion

    #region Fields
    private const string AutoTargets = "build/Acme.Tool.targets";
    private const string Props = "build/Acme.Tool.props";

    private readonly MsBuildPackage package = new();
    #endregion
}
