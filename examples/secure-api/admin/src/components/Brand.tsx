import iconUrl from "../assets/sefir-icon.svg";
import { cn } from "../lib/utils";

export function BrandMark({
  className,
  alt = "Sefir icon",
}: {
  className?: string;
  alt?: string;
}) {
  return <img src={iconUrl} alt={alt} className={cn("shrink-0 rounded-[26%]", className)} />;
}
