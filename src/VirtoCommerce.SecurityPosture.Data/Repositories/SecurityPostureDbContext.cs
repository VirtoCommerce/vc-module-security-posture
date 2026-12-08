using System.Reflection;
using Microsoft.EntityFrameworkCore;
using VirtoCommerce.Platform.Data.Extensions;
using VirtoCommerce.Platform.Data.Infrastructure;
using VirtoCommerce.SecurityPosture.Data.Models;

namespace VirtoCommerce.SecurityPosture.Data.Repositories;

public class SecurityPostureDbContext : DbContextBase
{
    public SecurityPostureDbContext(DbContextOptions<SecurityPostureDbContext> options)
        : base(options)
    {
    }

    protected SecurityPostureDbContext(DbContextOptions options)
        : base(options)
    {
    }

    public DbSet<AssessmentEntity> Assessments { get; set; }
    public DbSet<FindingEntity> Findings { get; set; }
    public DbSet<FindingEventEntity> FindingEvents { get; set; }
    public DbSet<ChangeRequestEntity> ChangeRequests { get; set; }
    public DbSet<RiskAcceptanceEntity> RiskAcceptances { get; set; }
    public DbSet<RuleSourceEntity> RuleSources { get; set; }
    public DbSet<RulePackVersionEntity> RulePackVersions { get; set; }
    public DbSet<AdvisoryEntity> Advisories { get; set; }
    public DbSet<ProfileEntity> Profiles { get; set; }
    public DbSet<EvidencePackEntity> EvidencePacks { get; set; }
    public DbSet<UxEventEntity> UxEvents { get; set; }
    public DbSet<GuardEventEntity> GuardEvents { get; set; }
    public DbSet<GuardRequestEntity> GuardRequests { get; set; }
    public DbSet<ApproverGrantEntity> ApproverGrants { get; set; }

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        modelBuilder.Entity<AssessmentEntity>().ToAuditableEntityTable("SecurityPostureAssessment");
        modelBuilder.Entity<AssessmentEntity>().HasIndex(x => new { x.TriggerKey, x.ScenarioId });
        modelBuilder.Entity<AssessmentEntity>().HasIndex(x => x.CreatedDate);

        modelBuilder.Entity<FindingEntity>().ToAuditableEntityTable("SecurityPostureFinding");
        modelBuilder.Entity<FindingEntity>().HasIndex(x => new { x.Fingerprint, x.ScenarioId }).IsUnique();
        modelBuilder.Entity<FindingEntity>().HasIndex(x => x.State);

        modelBuilder.Entity<FindingEventEntity>().ToEntityTable("SecurityPostureFindingEvent");
        modelBuilder.Entity<FindingEventEntity>().HasIndex(x => x.FindingId);

        modelBuilder.Entity<ChangeRequestEntity>().ToAuditableEntityTable("SecurityPostureChangeRequest");
        modelBuilder.Entity<ChangeRequestEntity>().HasIndex(x => x.IdempotencyKey);

        modelBuilder.Entity<RiskAcceptanceEntity>().ToAuditableEntityTable("SecurityPostureRiskAcceptance");
        modelBuilder.Entity<RiskAcceptanceEntity>().HasIndex(x => x.FindingId);

        modelBuilder.Entity<RuleSourceEntity>().ToAuditableEntityTable("SecurityPostureRuleSource");

        modelBuilder.Entity<RulePackVersionEntity>().ToAuditableEntityTable("SecurityPostureRulePackVersion");
        modelBuilder.Entity<RulePackVersionEntity>().HasIndex(x => new { x.PackId, x.Version, x.SourceId }).IsUnique();

        modelBuilder.Entity<AdvisoryEntity>().ToEntityTable("SecurityPostureAdvisory");

        modelBuilder.Entity<ProfileEntity>().ToAuditableEntityTable("SecurityPostureProfile");

        modelBuilder.Entity<EvidencePackEntity>().ToAuditableEntityTable("SecurityPostureEvidencePack");

        modelBuilder.Entity<UxEventEntity>().ToEntityTable("SecurityPostureUxEvent");
        modelBuilder.Entity<UxEventEntity>().HasIndex(x => new { x.TaskId, x.Iteration });

        modelBuilder.Entity<GuardEventEntity>().ToEntityTable("SecurityPostureGuardEvent");
        modelBuilder.Entity<GuardEventEntity>().HasIndex(x => x.CreatedDate);

        modelBuilder.Entity<GuardRequestEntity>().ToAuditableEntityTable("SecurityPostureGuardRequest");
        modelBuilder.Entity<GuardRequestEntity>().HasIndex(x => x.CreatedDate);
        modelBuilder.Entity<GuardRequestEntity>().HasIndex(x => x.State);
        modelBuilder.Entity<GuardRequestEntity>().HasIndex(x => x.Fingerprint);

        modelBuilder.Entity<ApproverGrantEntity>().ToAuditableEntityTable("SecurityPostureApproverGrant");
        modelBuilder.Entity<ApproverGrantEntity>().HasIndex(x => new { x.UserId, x.ValidUntil });

        switch (Database.ProviderName)
        {
            case "Pomelo.EntityFrameworkCore.MySql":
                modelBuilder.ApplyConfigurationsFromAssembly(Assembly.Load("VirtoCommerce.SecurityPosture.Data.MySql"));
                break;
            case "Npgsql.EntityFrameworkCore.PostgreSQL":
                modelBuilder.ApplyConfigurationsFromAssembly(Assembly.Load("VirtoCommerce.SecurityPosture.Data.PostgreSql"));
                break;
            case "Microsoft.EntityFrameworkCore.SqlServer":
                modelBuilder.ApplyConfigurationsFromAssembly(Assembly.Load("VirtoCommerce.SecurityPosture.Data.SqlServer"));
                break;
        }
    }
}
