using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace VirtoCommerce.SecurityPosture.Data.PostgreSql.Migrations
{
    /// <inheritdoc />
    public partial class Initial : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "SecurityPostureAdvisory",
                columns: table => new
                {
                    Id = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    SourceId = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: true),
                    Summary = table.Column<string>(type: "character varying(1024)", maxLength: 1024, nullable: true),
                    Details = table.Column<string>(type: "text", nullable: true),
                    Severity = table.Column<int>(type: "integer", nullable: false),
                    PackageName = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                    Introduced = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                    Fixed = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                    AliasesJson = table.Column<string>(type: "text", nullable: true),
                    Exploited = table.Column<bool>(type: "boolean", nullable: false),
                    PublishedDate = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    Url = table.Column<string>(type: "character varying(1024)", maxLength: 1024, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_SecurityPostureAdvisory", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "SecurityPostureAssessment",
                columns: table => new
                {
                    Id = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    ProfileId = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: true),
                    Trigger = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                    TriggerKey = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                    ScenarioId = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: true),
                    State = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: true),
                    StartedDate = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    CompletedDate = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    Score = table.Column<int>(type: "integer", nullable: false),
                    ScoreByCategoryJson = table.Column<string>(type: "text", nullable: true),
                    Passed = table.Column<int>(type: "integer", nullable: false),
                    Failed = table.Column<int>(type: "integer", nullable: false),
                    Errors = table.Column<int>(type: "integer", nullable: false),
                    NotApplicable = table.Column<int>(type: "integer", nullable: false),
                    OpenedFindings = table.Column<int>(type: "integer", nullable: false),
                    ResolvedFindings = table.Column<int>(type: "integer", nullable: false),
                    RegressedFindings = table.Column<int>(type: "integer", nullable: false),
                    FactsHash = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: true),
                    Error = table.Column<string>(type: "character varying(2048)", maxLength: 2048, nullable: true),
                    ResultsJson = table.Column<string>(type: "text", nullable: true),
                    CreatedDate = table.Column<DateTime>(type: "timestamp with time zone", nullable: false),
                    ModifiedDate = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    CreatedBy = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                    ModifiedBy = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_SecurityPostureAssessment", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "SecurityPostureChangeRequest",
                columns: table => new
                {
                    Id = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    Number = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: true),
                    FindingId = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: true),
                    ControlId = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: true),
                    Title = table.Column<string>(type: "character varying(512)", maxLength: 512, nullable: true),
                    ActionType = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                    TargetName = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                    TargetObjectType = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                    TargetObjectId = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: true),
                    BeforeValue = table.Column<string>(type: "character varying(1024)", maxLength: 1024, nullable: true),
                    AfterValue = table.Column<string>(type: "character varying(1024)", maxLength: 1024, nullable: true),
                    BlastRadius = table.Column<string>(type: "character varying(1024)", maxLength: 1024, nullable: true),
                    Risk = table.Column<string>(type: "character varying(2048)", maxLength: 2048, nullable: true),
                    ScoreGain = table.Column<int>(type: "integer", nullable: false),
                    State = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: true),
                    RequestedBy = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                    RequestedVia = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                    ApprovedBy = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                    DecidedDate = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    AppliedDate = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    Reason = table.Column<string>(type: "character varying(2048)", maxLength: 2048, nullable: true),
                    Error = table.Column<string>(type: "character varying(2048)", maxLength: 2048, nullable: true),
                    IdempotencyKey = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                    CreatedDate = table.Column<DateTime>(type: "timestamp with time zone", nullable: false),
                    ModifiedDate = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    CreatedBy = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                    ModifiedBy = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_SecurityPostureChangeRequest", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "SecurityPostureEvidencePack",
                columns: table => new
                {
                    Id = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    Framework = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                    PeriodFrom = table.Column<DateTime>(type: "timestamp with time zone", nullable: false),
                    PeriodTo = table.Column<DateTime>(type: "timestamp with time zone", nullable: false),
                    Sha256 = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: true),
                    PreviousSha256 = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: true),
                    ControlCount = table.Column<int>(type: "integer", nullable: false),
                    PassingControls = table.Column<int>(type: "integer", nullable: false),
                    Findings = table.Column<int>(type: "integer", nullable: false),
                    Exceptions = table.Column<int>(type: "integer", nullable: false),
                    Content = table.Column<string>(type: "text", nullable: true),
                    CreatedDate = table.Column<DateTime>(type: "timestamp with time zone", nullable: false),
                    ModifiedDate = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    CreatedBy = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                    ModifiedBy = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_SecurityPostureEvidencePack", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "SecurityPostureFinding",
                columns: table => new
                {
                    Id = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    Fingerprint = table.Column<string>(type: "character varying(512)", maxLength: 512, nullable: true),
                    ControlId = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: true),
                    Title = table.Column<string>(type: "character varying(512)", maxLength: 512, nullable: true),
                    Category = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                    Severity = table.Column<int>(type: "integer", nullable: false),
                    AssetType = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                    AssetKey = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                    AssetName = table.Column<string>(type: "character varying(512)", maxLength: 512, nullable: true),
                    State = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: true),
                    OwnerId = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: true),
                    OwnerName = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                    DueDate = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    FirstSeenDate = table.Column<DateTime>(type: "timestamp with time zone", nullable: false),
                    LastSeenDate = table.Column<DateTime>(type: "timestamp with time zone", nullable: false),
                    ResolvedDate = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    LastAssessmentId = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: true),
                    RemediationKind = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: true),
                    Detail = table.Column<string>(type: "character varying(2048)", maxLength: 2048, nullable: true),
                    EvidenceJson = table.Column<string>(type: "text", nullable: true),
                    FrameworksJson = table.Column<string>(type: "text", nullable: true),
                    AdvisoryIdsJson = table.Column<string>(type: "text", nullable: true),
                    Exploited = table.Column<bool>(type: "boolean", nullable: false),
                    ExternalKey = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: true),
                    ExternalUrl = table.Column<string>(type: "character varying(1024)", maxLength: 1024, nullable: true),
                    ScenarioId = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: true),
                    RegressionCount = table.Column<int>(type: "integer", nullable: false),
                    CreatedDate = table.Column<DateTime>(type: "timestamp with time zone", nullable: false),
                    ModifiedDate = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    CreatedBy = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                    ModifiedBy = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_SecurityPostureFinding", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "SecurityPostureFindingEvent",
                columns: table => new
                {
                    Id = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    FindingId = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: true),
                    Type = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                    FromState = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: true),
                    ToState = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: true),
                    Actor = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                    ActorType = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: true),
                    Client = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                    Comment = table.Column<string>(type: "character varying(2048)", maxLength: 2048, nullable: true),
                    CreatedDate = table.Column<DateTime>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_SecurityPostureFindingEvent", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "SecurityPostureProfile",
                columns: table => new
                {
                    Id = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    Name = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                    IsDefault = table.Column<bool>(type: "boolean", nullable: false),
                    OverridesJson = table.Column<string>(type: "text", nullable: true),
                    SlaJson = table.Column<string>(type: "text", nullable: true),
                    CreatedDate = table.Column<DateTime>(type: "timestamp with time zone", nullable: false),
                    ModifiedDate = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    CreatedBy = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                    ModifiedBy = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_SecurityPostureProfile", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "SecurityPostureRiskAcceptance",
                columns: table => new
                {
                    Id = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    FindingId = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: true),
                    ControlId = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: true),
                    FindingTitle = table.Column<string>(type: "character varying(512)", maxLength: 512, nullable: true),
                    Severity = table.Column<int>(type: "integer", nullable: false),
                    Reason = table.Column<string>(type: "character varying(2048)", maxLength: 2048, nullable: true),
                    CompensatingControl = table.Column<string>(type: "character varying(2048)", maxLength: 2048, nullable: true),
                    ExpiresDate = table.Column<DateTime>(type: "timestamp with time zone", nullable: false),
                    State = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: true),
                    RequestedBy = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                    ApprovedBy = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                    DecidedDate = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    CreatedDate = table.Column<DateTime>(type: "timestamp with time zone", nullable: false),
                    ModifiedDate = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    CreatedBy = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                    ModifiedBy = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_SecurityPostureRiskAcceptance", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "SecurityPostureRulePackVersion",
                columns: table => new
                {
                    Id = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    SourceId = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: true),
                    SourceName = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                    PackId = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: true),
                    Version = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                    Title = table.Column<string>(type: "character varying(512)", maxLength: 512, nullable: true),
                    Publisher = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                    Sha256 = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: true),
                    State = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: true),
                    ControlCount = table.Column<int>(type: "integer", nullable: false),
                    Content = table.Column<string>(type: "text", nullable: true),
                    DiffJson = table.Column<string>(type: "text", nullable: true),
                    ActivatedDate = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    ActivatedBy = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                    RejectReason = table.Column<string>(type: "character varying(2048)", maxLength: 2048, nullable: true),
                    CreatedDate = table.Column<DateTime>(type: "timestamp with time zone", nullable: false),
                    ModifiedDate = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    CreatedBy = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                    ModifiedBy = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_SecurityPostureRulePackVersion", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "SecurityPostureRuleSource",
                columns: table => new
                {
                    Id = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    Name = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                    Kind = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: true),
                    Location = table.Column<string>(type: "character varying(1024)", maxLength: 1024, nullable: true),
                    Path = table.Column<string>(type: "character varying(512)", maxLength: 512, nullable: true),
                    Ref = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: true),
                    ProtectedToken = table.Column<string>(type: "text", nullable: true),
                    Enabled = table.Column<bool>(type: "boolean", nullable: false),
                    AutoActivate = table.Column<bool>(type: "boolean", nullable: false),
                    Priority = table.Column<int>(type: "integer", nullable: false),
                    IsSystem = table.Column<bool>(type: "boolean", nullable: false),
                    LastCheckedDate = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    LastStatus = table.Column<string>(type: "character varying(2048)", maxLength: 2048, nullable: true),
                    LastCheckSucceeded = table.Column<bool>(type: "boolean", nullable: false),
                    CreatedDate = table.Column<DateTime>(type: "timestamp with time zone", nullable: false),
                    ModifiedDate = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    CreatedBy = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                    ModifiedBy = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_SecurityPostureRuleSource", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "SecurityPostureUxEvent",
                columns: table => new
                {
                    Id = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    SessionId = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: true),
                    UserName = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: true),
                    Persona = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                    TaskId = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: true),
                    Iteration = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                    ScenarioId = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: true),
                    Device = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: true),
                    Channel = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: true),
                    Type = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: true),
                    Target = table.Column<string>(type: "character varying(512)", maxLength: 512, nullable: true),
                    CreatedDate = table.Column<DateTime>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_SecurityPostureUxEvent", x => x.Id);
                });

            migrationBuilder.CreateIndex(
                name: "IX_SecurityPostureAssessment_CreatedDate",
                table: "SecurityPostureAssessment",
                column: "CreatedDate");

            migrationBuilder.CreateIndex(
                name: "IX_SecurityPostureAssessment_TriggerKey_ScenarioId",
                table: "SecurityPostureAssessment",
                columns: new[] { "TriggerKey", "ScenarioId" });

            migrationBuilder.CreateIndex(
                name: "IX_SecurityPostureChangeRequest_IdempotencyKey",
                table: "SecurityPostureChangeRequest",
                column: "IdempotencyKey");

            migrationBuilder.CreateIndex(
                name: "IX_SecurityPostureFinding_Fingerprint_ScenarioId",
                table: "SecurityPostureFinding",
                columns: new[] { "Fingerprint", "ScenarioId" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_SecurityPostureFinding_State",
                table: "SecurityPostureFinding",
                column: "State");

            migrationBuilder.CreateIndex(
                name: "IX_SecurityPostureFindingEvent_FindingId",
                table: "SecurityPostureFindingEvent",
                column: "FindingId");

            migrationBuilder.CreateIndex(
                name: "IX_SecurityPostureRiskAcceptance_FindingId",
                table: "SecurityPostureRiskAcceptance",
                column: "FindingId");

            migrationBuilder.CreateIndex(
                name: "IX_SecurityPostureRulePackVersion_PackId_Version_SourceId",
                table: "SecurityPostureRulePackVersion",
                columns: new[] { "PackId", "Version", "SourceId" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_SecurityPostureUxEvent_TaskId_Iteration",
                table: "SecurityPostureUxEvent",
                columns: new[] { "TaskId", "Iteration" });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "SecurityPostureAdvisory");

            migrationBuilder.DropTable(
                name: "SecurityPostureAssessment");

            migrationBuilder.DropTable(
                name: "SecurityPostureChangeRequest");

            migrationBuilder.DropTable(
                name: "SecurityPostureEvidencePack");

            migrationBuilder.DropTable(
                name: "SecurityPostureFinding");

            migrationBuilder.DropTable(
                name: "SecurityPostureFindingEvent");

            migrationBuilder.DropTable(
                name: "SecurityPostureProfile");

            migrationBuilder.DropTable(
                name: "SecurityPostureRiskAcceptance");

            migrationBuilder.DropTable(
                name: "SecurityPostureRulePackVersion");

            migrationBuilder.DropTable(
                name: "SecurityPostureRuleSource");

            migrationBuilder.DropTable(
                name: "SecurityPostureUxEvent");
        }
    }
}
