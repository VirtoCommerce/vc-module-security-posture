using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace VirtoCommerce.SecurityPosture.Data.PostgreSql.Migrations
{
    /// <inheritdoc />
    public partial class AddRuleSourceConfiguredBy : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "ConfiguredBy",
                table: "SecurityPostureRuleSource",
                type: "character varying(256)",
                maxLength: 256,
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "ConfiguredBy",
                table: "SecurityPostureRuleSource");
        }
    }
}
