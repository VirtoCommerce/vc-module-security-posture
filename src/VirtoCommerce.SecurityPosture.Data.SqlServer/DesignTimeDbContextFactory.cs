using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;
using VirtoCommerce.SecurityPosture.Data.Repositories;

namespace VirtoCommerce.SecurityPosture.Data.SqlServer;

public class DesignTimeDbContextFactory : IDesignTimeDbContextFactory<SecurityPostureDbContext>
{
    public SecurityPostureDbContext CreateDbContext(string[] args)
    {
        var builder = new DbContextOptionsBuilder<SecurityPostureDbContext>();
        var connectionString = args.Length != 0 ? args[0] : "Server=(local);User=virto;Password=virto;Database=VirtoCommerce3;";

        builder.UseSqlServer(
            connectionString,
            options => options.MigrationsAssembly(typeof(SqlServerDataAssemblyMarker).Assembly.GetName().Name));

        return new SecurityPostureDbContext(builder.Options);
    }
}
