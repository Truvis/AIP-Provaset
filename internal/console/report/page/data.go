package page

// add notes the numbers of one place, in the order of the series.
func (d *Data) add(name string, values ...int) {
	d.Names = append(d.Names, name)
	for i, v := range values {
		d.Series[i].Values = append(d.Series[i].Values, v)
	}
}
