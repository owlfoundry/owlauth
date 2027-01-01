import { render, screen } from "@testing-library/react";

import { DataTable } from "./Layout";

it("aligns column and row headers to the logical start", () => {
  render(
    <div dir="rtl">
      <DataTable
        label="Directory"
        rows={[{ id: "user-1", email: "user@example.test" }]}
        rowKey={(row) => row.id}
        columns={[
          { id: "id", header: "User ID", cell: (row) => row.id, rowHeader: true },
          { id: "email", header: "Email", cell: (row) => row.email },
        ]}
      />
    </div>,
  );

  for (const header of screen.getAllByRole("columnheader")) {
    expect(header).toHaveAttribute("scope", "col");
    expect(header).toHaveClass("text-start");
  }
  expect(screen.getByRole("rowheader")).toHaveClass("text-start");
  expect(screen.getByRole("cell")).toHaveClass("text-start");
});
