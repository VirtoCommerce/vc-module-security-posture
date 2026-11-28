using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;
using VirtoCommerce.SecurityPosture.Data.Repositories;

namespace VirtoCommerce.SecurityPosture.Data.PostgreSql;

public class DesignTimeDbContextFactory : IDesignTimeDbContextFactory<SecurityPostureDbContext>
{
    public SecurityPostureDbContext CreateDbContext(string[] args)
    {
        var builder = new DbContextOptionsBuilder<SecurityPostureDbContext>();
        var connectionString = args.Length != 0 ? args[0] : "Server=localhost;Username=virto;Password=virto;Database=VirtoCommerce3;";

        builder.UseNpgsql(
            connectionString,
            options => options.MigrationsAssembly(typeof(PostgreSqlDataAssemblyMarker).Assembly.GetName().Name));

        return new SecurityPostureDbContext(builder.Options);
    }
}
