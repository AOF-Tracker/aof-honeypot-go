package site

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"time"
)

// Each group of five pairs one layout with five different collections.
var brands = [...]string{
	"Offset", "Archway", "Dayshift", "Handwork", "Dogear",
	"Imprint", "Siteplan", "Local Hour", "Benchroom", "Bookfold",
	"Colorfield", "Courtyard", "Interval", "Make Space", "Paperback",
	"Print Union", "Threshold", "Side Stage", "Studio Index", "Flyleaf",
}

type collection struct {
	Title, Singular, Root, Intro string
	Tags                         []string
}

var types = []collection{
	{"Prints", "print", "prints", "Independent editions from artists working in ink, paper and color.", []string{"Landscape", "Abstract", "Botanical", "Geometric"}},
	{"Spaces", "space", "spaces", "An architectural field guide to places for work, rest and gathering.", []string{"Homes", "Public", "Studios", "Gardens"}},
	{"What's on", "event", "events", "A citywide program of live sets, new work and things to see after dark.", []string{"Music", "Exhibition", "Film", "Talk"}},
	{"Workshops", "workshop", "workshops", "Small group classes led by artists in their own studios. All materials included.", []string{"Printmaking", "Clay", "Textiles", "Drawing"}},
	{"Books", "book", "books", "A reading list from independent publishers and small presses.", []string{"Fiction", "Essays", "Poetry", "Design"}},
}

type record struct {
	title, credit, copy string
	art                 int
}

var records = [5][12]record{
	{
		{"Pacific Dusk", "Mara Ellis", "A low sun cuts a path through the tide. Three layers of ink turn the last few minutes of light into bands of deep blue.", 0},
		{"Soft Assembly", "Sami Park", "Overlapping arcs cut from a single paper model. Each plate shifts a few millimeters to reveal a new seam of color.", 1},
		{"Night Garden", "Nina Soto", "A climbing stem drawn from memory after walking home. Flat leaves give way to an open patch of midnight sky.", 2},
		{"After Hours", "Jules Okafor", "A study in repetition based on the stairwells and passageways of an empty cinema.", 3},
		{"Blue Divide", "Elliot West", "A ridge folds into the sea. A fine layer of ink catches the grain of the uncoated paper.", 4},
		{"Counterpoint", "Mara Ellis", "A suite of hand-cut shapes arranged like notes on a music stand. Printed in two passes.", 5},
		{"In the Grove", "Robin Reed", "Long shadows, slender trunks and the brief warmth of afternoon. Drawn during a summer residency.", 6},
		{"Sun Room", "Ana Vidal", "A set of nested doorways opens onto a sliver of light. The original drawing was made with a brass compass.", 7},
		{"Low Water", "Jules Okafor", "A quiet inlet on an overcast afternoon. A broad sweep of sky balances the dark weight of the cliffs.", 8},
		{"Signal Hill", "Nina Soto", "Loose waves roll across a solid ground. This edition grew from a stack of experimental test sheets.", 9},
		{"Wild Fig", "Sami Park", "A window plant becomes an oversize silhouette. Fine stems trace a route from the pot to the light.", 10},
		{"In Sequence", "Ana Vidal", "A grid of split circles turns a quarter step at a time. Every row begins where the last one finished.", 11},
	},
	{
		{"The Inlet House", "Vale Office", "A long cedar wall shields the kitchen from the road. On the opposite side, sliding doors open the whole room to the bay.", 0},
		{"Common Steps", "Plain Studio", "A public stair doubles as seating for a library square. Wide landings interrupt the climb at the edge of each reading room.", 3},
		{"Garden Office", "Linden Works", "A compact writing room fits between two mature pear trees. A narrow skylight keeps the desk bright in winter.", 2},
		{"Sun Court", "Soto & Lake", "Brick paths circle a shallow basin. Tall grasses soften the sound of the traffic outside the courtyard.", 7},
		{"Ridge Cabin", "Fold Architects", "Three rooms share a single roof line. Deep window seats frame different parts of the ridge.", 4},
		{"River Pavilion", "Civic Practice", "An open canopy gives the riverside market a permanent roof. Small kiosks fold away after the last stalls close.", 9},
		{"Weaving Shed", "Pine Office", "A roof of alternating glass and timber lights a row of looms. Storage along the north wall keeps the main floor open.", 11},
		{"The Orchard", "Wild Bureau", "An old service yard has become a pocket orchard. A low wall makes a continuous bench in the afternoon sun.", 6},
		{"Headland House", "Linden Works", "A narrow house bends around an outcrop of granite. The upper floor catches the morning sun before the lower terrace.", 8},
		{"Music Hall", "Vale Office", "Curved plaster panels hang above a small timber stage. The lobby doubles as a neighborhood rehearsal space.", 1},
		{"Painter's Loft", "Fold Architects", "A disused attic becomes a shared painting studio. Sliding shelves serve as temporary partitions between easels.", 5},
		{"Winter Beds", "Wild Bureau", "Evergreen leaves frame a sunken path. The glass house at its end opens for the neighborhood seed library.", 10},
	},
	{
		{"Coastal Frequencies", "Lower Hall", "A full live set for tape loops, voice and electric piano, with field recordings gathered along the harbor.", 0},
		{"Paper Cuts", "West Annex", "A group show of small works assembled entirely from the offcuts of much larger projects.", 1},
		{"Under the Canopy", "Garden Cinema", "Three short films follow the changing light under one stand of trees. A conversation with the editors follows.", 6},
		{"Making Space", "Union Room", "Local designers present five projects that began in vacant shopfronts. Questions from the floor close the evening.", 7},
		{"Color in Sound", "Studio B", "Two percussionists and a string quartet play a score drawn on a roll of colored paper.", 5},
		{"Open Editions", "Print House", "An evening viewing of new editions by six resident artists, with demonstrations at the proofing press.", 11},
		{"Tide Lines", "West Annex", "A restored feature about the last working boatyard in a coastal town. Presented with an original live score.", 8},
		{"A Living Archive", "Union Room", "How do you catalog a garden? Two archivists talk through an unusual collection of pressed leaves and letters.", 2},
		{"Night Shift", "Lower Hall", "Warm brass and angular rhythms from a new five-piece ensemble. The final set is fully improvised.", 3},
		{"On the Ridge", "Studio B", "Panoramic paper landscapes wrap around the gallery walls. The artist will lead a slow walk through the installation.", 4},
		{"Out of Season", "Garden Cinema", "A double bill of quiet comedies set in two seaside towns after the summer visitors leave.", 9},
		{"The Urban Fig", "Print House", "A conversation about street trees and the hidden life of city gardens, illustrated with hand-drawn maps.", 10},
	},
	{
		{"Coastal Layers", "Mara Ellis", "Separate a landscape into three color plates, register each layer and pull a small edition to take home.", 0},
		{"Coil & Curve", "Ren Gray", "Build a vessel from coils of red stoneware. Smooth the joins and shape a rim before the final firing.", 1},
		{"Leaf Studies", "Nina Soto", "Arrange leaves on fabric and use a small bundle press to transfer their silhouettes to cotton.", 2},
		{"Drawing Rhythm", "Jay Lin", "Use a brush pen and a set of timed prompts to build repeating shapes from simple marks.", 3},
		{"Two Ink Hills", "Elliot West", "Cut two landscape blocks and explore the third color that appears when the inks overlap.", 4},
		{"Slab Forms", "Ren Gray", "Make a set of interlocking trays using paper templates and rolled slabs of clay.", 5},
		{"Forest Dyes", "Nina Soto", "Create a small library of naturally dyed samples and bind them into a textile reference book.", 6},
		{"Ways of Seeing", "Jay Lin", "Practice measuring the empty space around doors and windows on a guided sketching walk.", 7},
		{"Water Marks", "Mara Ellis", "Work with a smooth plate and a soft roller to make one-off prints of reflections on water.", 8},
		{"Slip Lines", "Ren Gray", "Try combing and trailing colored slip across prepared tiles. Choose two samples for firing.", 9},
		{"Stitched Stems", "Ana Vidal", "Combine running stitch and appliqué in a small botanical wall hanging. No machine required.", 10},
		{"Building Pattern", "Jay Lin", "Draw a repeat tile from scratch and turn it into a larger paper composition.", 11},
	},
	{
		{"The Last Ferry", "Ada Mercer", "A night crossing brings two sisters back to the island where they grew up. By morning the harbor will have a new name.", 0},
		{"How Things Fit", "Theo Lane", "Twelve essays on everyday objects, from the handles on old doors to the books stacked beside a bed.", 1},
		{"Leaves in Transit", "Luz Pinto", "Short poems follow a collection of cuttings from one apartment to another, charting a decade of small moves.", 2},
		{"The Everyday Grid", "Sami Park", "A visual history of the quiet structures behind tickets, printed timetables and neighborhood newspapers.", 3},
		{"North of Here", "Kit Rowe", "A retired mapmaker sets out to find a pass that has vanished from the latest survey.", 4},
		{"Notes on Color", "Robin Reed", "A painter writes about choosing a palette, sharing a studio and the long life of a single tube of green.", 5},
		{"Between Trees", "Owen Frost", "A sequence of spare poems in which the same clearing appears in every season.", 6},
		{"Doors & Windows", "Ana Vidal", "Measured drawings and short interviews trace the changing face of a street through its entrances.", 7},
		{"Long Beach", "Ada Mercer", "During a winter at an empty hotel, a caretaker begins receiving letters addressed to an unfamiliar guest.", 8},
		{"The Listening Room", "Theo Lane", "A collection about the sounds of work, the pleasure of silence and the rituals of making a record.", 9},
		{"A Small Harvest", "Luz Pinto", "A debut collection about tending a garden in a city where the rain arrives all at once.", 10},
		{"Pattern Library", "Sami Park", "A sourcebook of hand-built patterns illustrated with working drawings and finished repeat designs.", 11},
	},
}

type Item struct {
	ID, Title, Credit, Copy, Tag, Meta, Detail, Image, URL string
	Bit                                                    int    `json:"-"`
	Saved                                                  bool   `json:"-"`
	Action                                                 string `json:"-"`
}
type Catalog struct {
	collection
	Brand               string
	Layout, Palette, ID int
	Items               []Item
}

func identity(id int) Catalog {
	k := (id - 1) % 5
	layout := (id - 1) / 5
	return Catalog{collection: types[k], Brand: brands[id-1], Layout: layout, Palette: (layout + k) % 4, ID: id}
}
func catalog(id int, seed uint64, epoch int64) Catalog {
	c := identity(id)
	c.Items = make([]Item, 0, 12)
	k := (id - 1) % 5
	randgen := rand.New(rand.NewPCG(seed, seed>>1))
	// Shuffle within each subject so a collection always has a mix of categories.
	var slots [4][]int
	for n := range slots {
		slots[n] = randgen.Perm(3)
	}
	for i := range 12 {
		j := slots[i%4][i/4]*4 + i%4
		row := records[k][j]
		key := fmt.Sprintf("%x", randgen.Uint32())
		tag := c.Tags[j%4]
		it := Item{ID: key, Title: row.title, Credit: row.credit, Copy: row.copy, Bit: 1 << j, Tag: tag,
			Image: fmt.Sprintf("/images/%d-%d.svg", row.art, c.Palette), URL: "/" + c.Root + "/" + key}
		switch k {
		case 0:
			it.Meta = []string{"Screen print", "Risograph", "Linocut"}[j%3]
			it.Detail = fmt.Sprintf("%s · %s · Edition of %d", it.Meta, []string{"50 × 70 cm", "A3", "30 × 40 cm"}[j%3], 25*(1+randgen.IntN(4)))
		case 1:
			it.Meta = []string{"West End", "Midtown", "North Shore"}[j%3]
			it.Detail = fmt.Sprintf("%s · %d m² · %d", it.Meta, 80+randgen.IntN(500), time.Unix(epoch, 0).UTC().Year()-randgen.IntN(8))
		case 2, 3:
			when := time.Unix(epoch, 0).UTC().AddDate(0, 0, i*2+2)
			it.Meta = when.Format("Mon, Jan 2")
			it.Detail = it.Meta + " · 7:30 pm · General admission"
			if k == 3 {
				it.Detail = fmt.Sprintf("%s · 10 am–1 pm · Studio %d", it.Meta, 1+j%4)
			}
		case 4:
			it.Meta = []string{"Valley Press", "Rook Books", "Bench Editions"}[j%3]
			it.Detail = fmt.Sprintf("%s · %d pages · Softcover", it.Meta, 96+randgen.IntN(12)*16)
		}
		c.Items = append(c.Items, it)
	}
	return c
}

func (it Item) matches(q, tag string) bool {
	return (tag == "" || tag == it.Tag) && strings.Contains(strings.ToLower(it.Title+" "+it.Credit+" "+it.Tag+" "+it.Meta), strings.ToLower(q))
}
