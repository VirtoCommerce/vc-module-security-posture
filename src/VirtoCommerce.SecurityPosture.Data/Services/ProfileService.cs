using System;
using System.Linq;
using System.Threading.Tasks;
using Microsoft.EntityFrameworkCore;
using VirtoCommerce.SecurityPosture.Core.Models;
using VirtoCommerce.SecurityPosture.Core.Services;
using VirtoCommerce.SecurityPosture.Data.Models;
using VirtoCommerce.SecurityPosture.Data.Repositories;

namespace VirtoCommerce.SecurityPosture.Data.Services;

public class ProfileService(SecurityPostureDbContext db, ISecurityPostureClock clock) : IProfileService
{
    public async Task<Profile> GetDefaultAsync()
    {
        var entity = await db.Profiles.AsNoTracking().FirstOrDefaultAsync(x => x.IsDefault);
        if (entity is not null)
        {
            return entity.ToModel();
        }
        var profile = new Profile { Id = "vc-recommended", Name = "VC Recommended", IsDefault = true, CreatedDate = clock.UtcNow, CreatedBy = "Security Posture" };
        await SaveAsync(profile);
        return profile;
    }

    public async Task<Profile> SaveAsync(Profile profile)
    {
        var entity = await db.Profiles.FirstOrDefaultAsync(x => x.Id == profile.Id);
        if (entity is null)
        {
            entity = new ProfileEntity { Id = profile.Id ?? Guid.NewGuid().ToString("N"), CreatedDate = clock.UtcNow, CreatedBy = profile.CreatedBy };
            db.Profiles.Add(entity);
        }
        entity.Name = profile.Name;
        entity.IsDefault = profile.IsDefault;
        entity.OverridesJson = Json.Write(profile.Overrides);
        entity.SlaJson = Json.Write(profile.SlaDays);
        entity.ModifiedDate = clock.UtcNow;
        await db.SaveChangesAsync();
        return entity.ToModel();
    }
}
